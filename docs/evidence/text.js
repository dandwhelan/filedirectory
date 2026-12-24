// Reads text files that say who reached a machine, where it connected to, what ran and where copies could have gone:
//   the logs and settings of remote access tools (AnyDesk, TeamViewer, Splashtop, RustDesk, Supremo, UltraViewer, VNC,
//   ngrok, OpenSSH and more: ROUTES has them all), rclone.conf, setupapi.dev.log, the hosts file, saved Remote Desktop
//   connections (.rdp), known_hosts and authorized_keys, FileZilla and WinSCP, Windows 11's list of programs started
//   from the desktop, Defender's own log, the firewall's log, crash reports and PowerShell transcripts.
// ``look`` opens any text file: a table, a log, JSON, XML or plain text.
// docs/evidence/README.md has the contract. Many of these files hold passwords and keys. ``read`` builds a result from
// named fields that are safe to show, never from a whole line. ``look`` shows the whole file, so each value goes
// through ``hide`` (what the words around it say) and ``secretName`` (what its own name says) first.
// Where nobody has described a log's lines in public, the file is recognised and the person is told to open it.
(function (root) {
  "use strict";
  function reader() {
    const MOST = { events: 200000, rows: 200, small: 16 * 1024 ** 2, large: 256 * 1024 ** 2, line: 4000 };
    const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
    const cut = (s, most) => (s.length > most ? s.slice(0, most) + "…" : s);
    const tidy = (s, most) => cut(String(s === undefined || s === null ? "" : s).replace(/[\u0000-\u001f\u007f]+/g, " ").trim(), most || 200);
    const source = (w) => w.name + (w.folder ? ", in " + w.folder : "");

    // ---- text
    // A log that was open when the machine crashed can end in a run of zeros.
    function noTail(b) {
      let end = b.length;
      while (end && !b[end - 1]) end--;
      return b.length - end > 1 ? b.subarray(0, end) : b;
    }
    // The same can be in the middle of one that was written to again afterwards.
    const noZeros = (s) => (s.includes("\0") ? s.replace(/\0+/g, "") : s);
    function decoded(b) {
      const cut = noTail(b).length;
      if (!cut || (cut === 1 && !b[0])) return null;
      b = b.subarray(0, Math.min(b.length, cut + (cut & 1)));
      const wide = (from, big) => {
        let part = b.subarray(from, b.length - ((b.length - from) & 1));
        if (big) {
          const swapped = new Uint8Array(part.length);
          for (let i = 0; i + 1 < part.length; i += 2) { swapped[i] = part[i + 1]; swapped[i + 1] = part[i]; }
          part = swapped;
        }
        return new TextDecoder("utf-16le").decode(part);
      };
      if (b[0] === 0xff && b[1] === 0xfe) return wide(2, false);
      if (b[0] === 0xfe && b[1] === 0xff) return wide(2, true);
      const n = Math.min(b.length, 4096) & ~1;
      let even = 0, odd = 0;
      for (let i = 0; i < n; i += 2) { if (!b[i]) even++; if (!b[i + 1]) odd++; }
      if (n >= 4 && odd > n / 2 * 0.8 && even < n / 2 * 0.1) return wide(0, false);
      if (n >= 4 && even > n / 2 * 0.8 && odd < n / 2 * 0.1) return wide(0, true);
      if (even + odd > (b.length > cut ? 1 : 0)) return null; // not text
      b = b.subarray(0, cut);
      return new TextDecoder(isUtf8(b) ? "utf-8" : "windows-1252").decode(b); // drops its byte order mark
    }
    // Older programs write one byte for each letter, in Windows' own set. Letters that make sense as UTF-8 settle it.
    function isUtf8(b) {
      let good = 0, bad = 0;
      for (let i = 0; i < b.length; i++) {
        const c = b[i];
        if (c < 128) continue;
        const more = c >= 0xc2 && c < 0xe0 ? 1 : c >= 0xe0 && c < 0xf0 ? 2 : c >= 0xf0 && c < 0xf5 ? 3 : 0;
        let k = 1;
        while (k <= more && (b[i + k] & 0xc0) === 0x80) k++;
        if (more && k > more) { good++; i += more; } else bad++;
      }
      return good >= bad;
    }

    // Each line with its number. A line too long to be real is cut.
    function* lines(text) {
      for (let at = 0, n = 1; at < text.length; n++) {
        let end = text.indexOf("\n", at);
        if (end < 0) end = text.length;
        const stop = end > at && text[end - 1] === "\r" ? end - 1 : end;
        yield [text.slice(at, Math.min(stop, at + MOST.line)), n];
        at = end + 1;
      }
    }

    // Unix seconds from the parts of a date as written, or 0 when there is no such date.
    function time(y, mo, d, h, mi, s) {
      const t = Date.UTC(+y, mo - 1, +d, +h, +mi, +(s || 0)) / 1000, back = new Date(t * 1000);
      return +y >= 1980 && +y < 2100 && back.getUTCMonth() === mo - 1 && back.getUTCDate() === +d && +h < 24 && +mi < 60 && +(s || 0) < 60 ? t : 0;
    }

    // Puts events in order, and keeps the newest when there are too many.
    function log(out, events) {
      events.sort((a, b) => a.t - b.t);
      if (events.length > MOST.events) {
        out.notes.push(`Only the newest ${count(MOST.events)} events are kept: ${count(events.length - MOST.events)} older ones were left out.`);
        events = events.slice(-MOST.events);
      }
      if (events.length) { out.events = events; out.from = events[0].t; out.to = events[events.length - 1].t; }
      return out;
    }
    function list(out, title, where, from, rows) {
      if (!rows.length) return;
      if (rows.length > MOST.rows) out.notes.push(`Only ${MOST.rows} of the ${count(rows.length)} entries are listed.`);
      (out.lists || (out.lists = [])).push({ title, who: where.user, from, t: where.modified, rows: rows.slice(0, MOST.rows) });
    }

    // ---- what must not be shown (evtx.js and links.js have the same lines, and a test compares them)
    // A command, a script or a setting can have a password, key, token or cookie in it. Each pattern finds one kind
    // of place for one and leaves the words around it. When in doubt the value is hidden.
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

    // ---- names that say their value is a secret
    // ``hide`` above knows a secret by the words around it. These know it by the name of the column, setting, element
    // or field it is in. A name that only talks about one (PasswordLastSet, token_type, KeyName) is left alone.
    const SECRET_WORD = /^(?:pass|passw|passwd|passwords?|pwd|pw|passphrase|passcode|passkey|secrets?|tokens?|cookies?|credentials?|authorization|bearer|psk|gsk|sas|pkey|ntlm|nthash|lmhash|pin|otp|totp|\w{1,40}(?:password|passwd|passphrase|secret|token))$/;
    const SECRET_PART = /basicauth|(?:api|access|account|auth|client|encryption|licen[cs]e|machine|master|private|product|secret|session|shared|signing|storage)key(?!word|board)|keypem|keydata|keypair|connectionstrings?|connstr/;
    const ABOUT_ONE = /^(?:required|expires|changeable|changed?|last|set|age|length|min|max|policy|method|scheme|realm|user|username|server|host|port|service|level|dir|directory|description|error|label|title|files?|paths?|folder|names?|ids?|types?|counts?|enabled|disabled|allowed|url|uri|endpoint|format|hint|prompt|status|state|mode|days|times?|dates?|created|modified|at|versions?|provider|algorithm|source|lifetime|size)$/;
    const NOT_THAT_KEY = /^(?:registry|hot|short|shortcut|parent|foreign|primary|sub|host|sort|partition|cache|row|group|run|uninstall|storage|public)$/;
    const wordsOf = (name) => String(name).slice(-200).replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z])([A-Z][a-z])/g, "$1 $2").toLowerCase().split(/[^a-z]+/).filter(Boolean);
    const named = new Map(); // the same few names come again and again
    function secretName(name) {
      let is = named.get(name);
      if (is !== undefined) return is;
      const words = wordsOf(name), all = words.join(""), last = words[words.length - 1] || "";
      is = !!last && !words.includes("public") && !/expir|require/.test(all) && (/access(?:key|token)|privatekey/.test(all) ? !/(?:path|file|type|url)$/.test(all)
        : !ABOUT_ONE.test(last) && (words.some((w) => SECRET_WORD.test(w)) || SECRET_PART.test(all) || last === "auth" || (last === "key" && !NOT_THAT_KEY.test(words[words.length - 2] || ""))));
      if (named.size > 5000) named.clear();
      if (String(name).length < 200) named.set(name, is);
      return is;
    }
    // A value that cannot be the secret itself: nothing, yes or no, one digit, or where a key is kept.
    const PLAIN = /^(?:|true|false|null|nil|yes|no|none|on|off|n\/a|basic|digest|bearer|ntlm|kerberos|negotiate|windows|anonymous|oauth2?|\d|0x0+|[*-]+|\(hidden\))$/i;
    const PLACE = /^["']?(?:[a-z]:[\\/]|\\\\[\w.]|%\w+%|__\w+__|HK(?:LM|CU|U|CR|CC|EY_)|Registry::|~[\\/]|\/(?:etc|home|mnt|opt|root|tmp|usr|var)\/)/i;
    const secretValue = (name, v) => secretName(name) && !PLAIN.test(v.trim().replace(/^(["'])(.*)\1,?$/, "$2")) && !(PLACE.test(v) && /key$/i.test(String(name).trim()));
    // A sign-in in front of a server's name where there is no :// to find it by (name:password@server).
    const HOST_NAME = /(?:host|server|address|url|endpoint|remote|proxy|site)$/i;
    const noSignIn = (v) => (v.includes("@") ? v.replace(/^((?:["']|[a-z][a-z0-9+.-]{0,20}:\/\/)?[^\s:@\/"']{1,200}:)([^\s@"']{1,300})(?=@)/i, "$1" + HID) : v);
    const TOLD = /(\bpass(?:word|phrase|code)?\s{1,5}(?:(?:is\s{1,5}|was\s{1,5}|has been\s{1,5})?(?:now\s{1,5})?(?:set|changed|reset)\s{1,5}to|is|was|=>|->)\s{1,5}["']?)(?!(?:a|an|the|not|in|of|on|to|too|for|now|wrong|empty|blank|set|sent|required|expired|disabled|enabled|used|accepted|rejected|denied|correct|incorrect|invalid|valid|successful|changed|reset|missing)\b)(?!\(hidden)([^\s"',;]+)/gi;

    // Takes the secrets out of text one line at a time. Gives back null for a line that is only part of a key.
    const SETTING_LINE = /^(\s*(?:export |set |- |\/\/ ?|[#;]{1,3} ?)?["']?)([A-Za-z_@$][\w .$@\/-]{0,80}?)(["']?\s{0,10}(?::[isb]:|:=|=>|[=:])\s{0,10})(\S.*)$/;
    const NAME_ALONE = /^(\s*)(?:- )?["']?([A-Za-z_][\w .-]{0,80})["']?\s{0,10}:\s{0,10}(?:[|>][-+0-9]{0,3})?\s{0,10}$/;
    const NEXT_SETTING = /^\s{0,20}["']?(?!Proc-Type|DEK-Info|Private-)[A-Za-z_][\w.-]{0,60}["']?\s{0,3}(?::\s|=\s?[^=\s])/;
    const KEY_BLOCK = /(-----BEGIN [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----).*?(-----END |(?=-----BEGIN )|$)/g;
    function cleaner() {
      let inKey = false, under = -1; // inside a private key, or below a name whose value is on the next lines
      return (line) => {
        if (inKey) {
          if (/-----END /.test(line)) { inKey = false; return line.replace(/^.*?(?=-----END )/, ""); }
          if (/^[\sA-Za-z0-9+/=:,\\"'|.-]*$/.test(line) && !NEXT_SETTING.test(line)) return null;
          inKey = false; // the key was cut off
        }
        if (under >= 0) {
          const lead = /^\s*/.exec(line)[0].length;
          if (!line.trim()) return line;
          if (lead > under || (lead === under && line[lead] === "-")) return line.slice(0, lead) + HID;
          under = -1;
        }
        if (line.includes("PRIVATE KEY")) {
          // A key on one line, as settings files write it, or the first line of one.
          line = line.replace(KEY_BLOCK, (all, begin, end, at) => { if (!end && at + all.length === line.length) inKey = true; return begin + " " + HID + end; });
          if (inKey) { const at = line.lastIndexOf("-----BEGIN "); return hide(line.slice(0, at)) + line.slice(at); }
        }
        if (/^Private-Lines: \d/.test(line)) { inKey = true; return line + " " + HID; } // PuTTY's own kind of key file
        if (line.includes("<") && /<\/?[A-Za-z][\w:.-]*[\s>\/]/.test(line)) line = xml(line);
        const alone = NAME_ALONE.exec(line), m = !alone && SETTING_LINE.exec(line);
        if (alone && secretName(alone[2])) { under = alone[1].length; return line; }
        if (m) {
          if (secretValue(m[2], m[4])) return m[1] + m[2] + m[3] + HID;
          if (HOST_NAME.test(m[2])) line = m[1] + m[2] + m[3] + noSignIn(m[4]);
        }
        line = hide(line);
        return /pass/i.test(line) ? line.replace(TOLD, "$1" + HID) : line;
      };
    }
    // The same for a value that may be several lines, such as a cell or a field.
    function clean(s) {
      if (!s.includes("\n")) { const line = cleaner()(s); return line === null ? HID : line; }
      const one = cleaner(), out = [];
      for (const line of s.split("\n")) { const said = one(line); if (said !== null) out.push(said); }
      return out.join("\n");
    }

    // XML: what is between the tags of an element whose name is a secret's, an attribute with such a name, and the
    // value beside a name (<add key="ApiKey" value="..."/>, <setting name="Password"><value>...</value></setting>).
    const TAG = /<(\/?)([A-Za-z_][\w:.-]{0,200})/y;
    function xml(text) {
      const out = [], none = {};
      let at = 0, until = "", depth = 0, tag = "", next = false;
      // A quote or an & is written as a word (&quot;, &amp;) here, so what is around a secret is only seen once those are put back.
      const quoted = (s) => {
        s = hide(s);
        if (!/&(?:quot|apos|amp|#3[489]);/.test(s)) return s;
        const plain = s.replace(/&(?!(?:quot|apos|amp|#3[489]);)/g, "\u0001").replace(/&(?:quot|#34);/g, '"').replace(/&(?:apos|#39);/g, "'").replace(/&(?:amp|#38);/g, "&"), said = hide(plain).replace(/([?&]h=[^&]{1,253}(?:&\w=[^&]{0,300}){0,8}&k=)[^&\s"']{1,4000}/g, "$1" + HID);
        return said === plain ? s : said.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/'/g, "&apos;").replace(/\u0001/g, "&");
      };
      const words = (s) => {
        const said = s.trim();
        if (!said) return s;
        if (until) return PLAIN.test(said) ? s : s.slice(0, s.indexOf(said)) + HID + s.slice(s.indexOf(said) + said.length);
        if (/^(?:key|name|id|property)$/i.test(tag) && secretName(said)) next = true;
        return HOST_NAME.test(tag) ? noSignIn(quoted(s)) : quoted(s);
      };
      while (at < text.length) {
        let open = text.indexOf("<", at);
        if (open < 0) open = text.length;
        if (open > at) out.push(words(text.slice(at, open)));
        if (open >= text.length) break;
        if (text.startsWith("<![CDATA[", open)) {
          let end = none.data ? -1 : text.indexOf("]]>", open);
          if (end < 0) { none.data = true; end = text.length; }
          out.push("<![CDATA[", words(text.slice(open + 9, end)), text.slice(end, end + 3));
          at = end + 3;
          continue;
        }
        TAG.lastIndex = open;
        const m = TAG.exec(text);
        if (!m) { const n = text.startsWith("<!" + "--", open) ? 4 : 1; out.push(text.slice(open, open + n)); at = open + n; continue; }
        // The end of the tag: the first > that is not in quotes. A quote that never closes is only a character.
        let end = open + m[0].length;
        for (;;) {
          const c = text[end];
          if (c === undefined || c === ">" || c === "<") break;
          if ((c === '"' || c === "'") && !none[c]) { const shut = text.indexOf(c, end + 1); if (shut < 0) none[c] = true; else end = shut; }
          end++;
        }
        const whole = text.slice(open, end), alone = whole.endsWith("/"), shuts = !!m[1];
        tag = m[2];
        // In <add key="Name" value="..."/> the key is a name, not a secret.
        const pair = /^(?:add|remove|entry|item|param|property|setting|string|data)$/i.test(tag) || /\svalue\s{0,20}=/i.test(whole);
        let secret = false;
        const kept = shuts ? whole : m[0] + whole.slice(m[0].length).replace(/([\w:.-]{1,200})(\s{0,20}=\s{0,20})("[^"]*"?|'[^']*'?)/g, (all, name, eq, v) => {
          if (/^(?:key|name|id|property)$/i.test(name) && secretName(v.slice(1, -1))) { secret = true; return all; }
          return !(pair && /^key$/i.test(name)) && secretValue(name, v.slice(1).replace(/["']$/, "")) ? name + eq + v[0] + HID + v[0] : name + eq + v[0] + (HOST_NAME.test(name) ? noSignIn(quoted(v.slice(1, v.length > 1 && v.endsWith(v[0]) ? -1 : undefined))) : quoted(v.slice(1, v.length > 1 && v.endsWith(v[0]) ? -1 : undefined))) + v[0];
        });
        out.push(secret || until ? kept.replace(/(\b(?:value|val|default|data|content|text)\s{0,20}=\s{0,20})("[^"]*"?|'[^']*'?)/gi, (all, before, v) => (PLAIN.test(v.slice(1, -1)) ? all : before + v[0] + HID + v[0])) : kept);
        if (until) { if (tag === until) { if (shuts) { if (!--depth) until = ""; } else if (!alone) depth++; } }
        else if (!shuts && !alone && (secret || next || secretName(tag))) { until = tag; depth = 1; }
        if (!shuts) next = false;
        at = end;
        if (text[at] === ">") { out.push(">"); at++; }
      }
      return out.join("");
    }

    // JSON, set out with one value on each line. It is written from the file's own characters, so a long number keeps
    // every digit and a file that is cut short is shown as far as it goes. ``most`` is how much to write.
    function json(text, most, flat) {
      const out = [], stack = [], WORD = /[^\s"{}\[\],:]+/y;
      let at = 0, size = 0, whole = true, fresh = true, broken = false;
      const put = (s) => { out.push(s); size += s.length; };
      const line = (n) => { if (!flat) put("\n" + "  ".repeat(Math.min(n, 60))); };
      const top = () => stack[stack.length - 1];
      const lead = () => { const f = top(); if (f && f.list && fresh) line(stack.length); fresh = false; };
      const value = (raw, plain) => {
        const f = top();
        lead();
        let said = raw;
        if (f && f.waiting) {
          const holds = /^(?:value|val|data|content|default)$/i.test(f.key), isKey = /^key$/i.test(f.key);
          // Beside a "value", a "key" is a name and not a secret.
          if (holds && f.keyAt >= 0) out[f.keyAt] = f.keyWas;
          if (isKey) { f.keyAt = out.length; f.keyWas = raw; }
          if (/^(?:name|key|id|field|property)$/i.test(f.key)) { f.name = plain; if (f.valueAt >= 0 && secretName(plain)) out[f.valueAt] = '"' + HID + '"'; }
          if ((f.secret || (secretName(f.key) && !(isKey && f.valueAt >= 0)) || (f.name && holds && secretName(f.name))) && !PLAIN.test(plain) && !(PLACE.test(plain) && /key$/i.test(f.key))) said = '"' + HID + '"';
          if (holds) f.valueAt = out.length;
          f.waiting = false;
        } else if (f && f.secret && !PLAIN.test(plain)) said = '"' + HID + '"';
        if (said === raw && raw[0] === '"') {
          const kept = clean(f && HOST_NAME.test(f.key || "") ? noSignIn(plain) : plain);
          if (kept !== plain) said = JSON.stringify(kept);
          if (said.length > 20000) said = said.slice(0, 20000) + '…"';
        }
        put(said);
      };
      while (at < text.length) {
        if (size > most) { whole = false; break; }
        const c = text[at];
        if (c === " " || c === "\n" || c === "\r" || c === "\t") { at++; continue; }
        const f = top();
        if (c === "{" || c === "[") {
          lead();
          stack.push({ list: c === "[", key: "", waiting: false, name: "", valueAt: -1, keyAt: -1, keyWas: "", secret: !!f && (f.secret || (f.waiting && secretName(f.key) && !/auth$/i.test(f.key))) });
          if (f) f.waiting = false;
          put(c);
          fresh = true;
          at++;
        } else if (c === "}" || c === "]") {
          if (f) { stack.pop(); if (!fresh) line(stack.length); }
          put(c);
          fresh = false;
          at++;
        } else if (c === ",") { put(","); if (flat) put(" "); fresh = true; if (f) { f.waiting = false; f.key = ""; } if (!f) line(0); at++; }
        else if (c === ":") { put(": "); if (f) f.waiting = true; at++; }
        else if (c === '"') {
          let end = at;
          for (;;) {
            end = text.indexOf('"', end + 1);
            if (end < 0) { end = text.length; whole = false; broken = true; break; }
            let back = 0;
            while (text[end - 1 - back] === "\\") back++;
            if (!(back & 1)) break;
          }
          const raw = text.slice(at, end + 1);
          let plain = raw.slice(1, -1);
          if (raw.includes("\\")) try { plain = JSON.parse(raw); } catch (e) { plain = plain.replace(/\\(?:u([0-9a-f]{4})|([^]?))/gi, (m, code, c) => (code ? String.fromCharCode(parseInt(code, 16)) : { n: "\n", r: "\r", t: "\t", b: "", f: "", u: "" }[c] ?? c)); }
          at = end + 1;
          if (f && !f.list && !f.waiting) { if (fresh) line(stack.length); fresh = false; f.key = plain; put(raw); }
          else value(raw, plain);
        } else {
          WORD.lastIndex = at;
          const m = WORD.exec(text), word = m ? m[0] : c; // a space of some other kind
          at += word.length;
          value(word, word);
        }
      }
      // Cut off before the name that goes with a value: it may have been a secret's.
      for (const f of stack) if (f.valueAt >= 0 && (broken || !f.name) && out[f.valueAt][0] === '"') out[f.valueAt] = '"' + HID + '"';
      return { text: out.join("").replace(/^\n/, ""), whole: whole && !stack.length };
    }

    // ---- what is safe to show
    const HIDDEN = "(not shown: it may hold a password)";
    // One field. In a damaged file two lines can run together and bring a password into the field before it,
    // so a field also ends at the first character that is not text.
    const safe = (v, most) => (/(?:pass|token|secret|key|auth|private|credential|sas|sig)\w*\s*:|=/i.test(v) ? HIDDEN : tidy(v.split(/[\u0000-\u0008\u000a-\u001f\u007f]/, 1)[0], most));
    // A server's name or address, without a sign-in written in front of it (name:password@server).
    function hostOnly(s) {
      const host = s.slice(s.lastIndexOf("@") + 1).replace(/^[a-z][a-z0-9+.-]{0,20}:\/\//i, "").trim();
      return !host || /^(?:[\p{L}\p{N}_.-]{1,253}|\[?[0-9a-f:.]{2,45}(?:%\w{1,20})?\]?)(?::\d{1,5})?$/iu.test(host) ? host : HIDDEN;
    }
    // A web address without a sign-in, what follows a ? or #, or a folder that could be a share's own key.
    function safeUrl(s) {
      const m = /^([a-z][a-z0-9+.-]{0,20}:\/\/)?([^/\\?#]*)([^?#]*)/i.exec(s.trim()), host = hostOnly(m[2]);
      if (/@/.test(m[3]) || !host || host === HIDDEN) return HIDDEN;
      const path = m[3].split("/").map((p) => (!p || (/^[\w .~%-]{1,40}$/.test(p) && !/^(?=.*\d)(?=.*[a-z])[\w-]{15,}$/i.test(p)) ? p : "…")).join("/");
      return tidy((m[1] || "") + host + path);
    }

    // ---- AnyDesk
    const ACCEPTED = { user: "accepted by a person at the machine", password: "let in by the unattended access password", passwd: "let in by the unattended access password" };
    function anydeskSessions(text, where) {
      const events = [], out = { what: "AnyDesk list of sessions", records: 0, notes: [] };
      let odd = 0, outward = 0;
      for (const [line, n] of lines(text)) {
        if (!line.trim()) continue;
        out.records++;
        const m = /^\s*(Incoming|Outgoing)\s+(\d{4})-(\d\d)-(\d\d),?\s+(\d\d):(\d\d)(?::(\d\d))?\s+(\S+)\s+(\S.*)$/i.exec(line);
        const t = m ? time(m[2], m[3], m[4], m[5], m[6], m[7]) : 0;
        if (!t) { odd++; continue; }
        const went = m[1].toLowerCase() === "outgoing", how = tidy(m[8], 40), rest = m[9].trim().split(/\s+/);
        const number = tidy(rest[rest.length - 1], 60), alias = tidy(rest.slice(0, -1).join(" "), 100), no = /^reject/i.test(how);
        if (went) outward++;
        const other = number + (alias && alias !== number ? ` (${alias})` : "");
        events.push({ t, kind: "remote-session", what: no ? "AnyDesk session turned away" : went ? "AnyDesk session went out" : "AnyDesk session came in", who: where.user,
          detail: `${went ? "To" : "From"} AnyDesk number ${other}, ` + (no ? "rejected" : ACCEPTED[how.toLowerCase()] || `accepted by "${how}"`), from: `${where.name}, line ${n}` });
      }
      if (!events.length && !/anydesk/i.test(where.folder)) return null;
      if (events.length) out.notes.push("AnyDesk writes these times in UTC, to the minute. A wrong password is not recorded here.");
      if (outward) out.notes.push("AnyDesk only lists a session that went out when it was started by an invitation, so others can be missing.");
      if (odd) out.notes.push(`${count(odd)} ${odd === 1 ? "line was" : "lines were"} not in the usual layout and could not be read.`);
      return log(out, events);
    }

    // The trace is a large log. Only these messages are kept, each only from the part of AnyDesk that writes it.
    const TRACE = [
      { by: "anynet.any_socket", says: /^Logged in from (\[[0-9a-f:.]+\]|[\w.:-]+):(\d{1,5})(?!\d)/i, make: (m) => ({ what: "AnyDesk connection came in", detail: `From ${m[1]}, port ${m[2]}`, host: m[1].replace(/^\[|\]$/g, "") }) },
      { by: "anynet.any_socket", says: /^Accepting the connect request/i, make: () => ({ what: "AnyDesk accepted a connection request", detail: "Accepted by the program: it does not show that a person agreed" }) },
      { by: "app.prepare_task", says: /^Preparing files in '(.*)'/i, make: (m) => ({ what: "AnyDesk file transfer started", detail: "Files in this folder were made ready to send", path: tidy(m[1], 1000) }) },
      { by: "app.local_file_transfer", says: /^Download started/i, make: () => ({ what: "AnyDesk file transfer started", detail: "A download to this machine" }) },
      { by: "app.ft_src_session", says: /^New session/i, make: () => ({ what: "AnyDesk file transfer started", detail: "Files copied on this machine were offered to the other side" }) },
    ];
    function anydeskTrace(text, where) {
      const events = [], out = { what: "AnyDesk log", records: 0, notes: [] };
      const wanted = / - (?:Logged in from |Accepting the connect request|Preparing files in |Download started|New session)/gi;
      let at = 0, n = 1;
      const upTo = (to) => { for (let i = text.indexOf("\n", at); i >= 0 && i < to; i = text.indexOf("\n", at)) { n++; at = i + 1; } };
      for (let hit = wanted.exec(text); hit; hit = wanted.exec(text)) {
        upTo(hit.index);
        let end = text.indexOf("\n", hit.index);
        if (end < 0) end = text.length;
        wanted.lastIndex = end; // one event for each line at most
        const m = /^\s*\w+\s+(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)(?:\.\d+)?\s(.{0,200}?)\s([a-z_]\w*(?:\.\w+)+) - (.*)$/i.exec(text.slice(at, Math.min(end, at + MOST.line)).replace(/\r$/, ""));
        const t = m ? time(m[1], m[2], m[3], m[4], m[5], m[6]) : 0;
        if (!t) continue;
        for (const rule of TRACE) {
          const said = rule.by === m[8].toLowerCase() && rule.says.exec(m[9]);
          if (said) { events.push({ t, kind: "remote-session", who: where.user, ...rule.make(said), from: `${where.name}, line ${n}` }); break; }
        }
        // A log of nothing but these lines is not real, but it must not fill the memory.
        if (events.length >= MOST.events * 2) { events.splice(0, MOST.events); out.dropped = (out.dropped || 0) + MOST.events; }
      }
      upTo(text.length);
      out.records = n - (at >= text.length ? 1 : 0);
      if (out.dropped) out.notes.push(`${count(out.dropped)} of the oldest events were left out.`);
      delete out.dropped;
      out.notes.push(events.length ? "AnyDesk writes the times in this log in UTC." : "The log has no incoming connection and no file transfer.",
        "A rejected session is not looked for here: connection_trace.txt has those. Whether a password was set for unattended access is not read from this log.");
      return log(out, events);
    }

    // ---- TeamViewer
    function teamviewer(text, where, incoming) {
      const events = [], out = { what: incoming ? "TeamViewer list of sessions that came in" : "TeamViewer list of sessions that went out", records: 0, notes: [] };
      let odd = 0;
      for (const [line, n] of lines(text)) {
        if (!line.trim()) continue;
        out.records++;
        // Found by its dates and cut up by hand: a name can hold spaces, and a pattern for that is slow on a damaged line.
        const d = /(\d\d)-(\d\d)-(\d{4})\s(\d\d):(\d\d):(\d\d)\s(\d\d)-(\d\d)-(\d{4})\s(\d\d):(\d\d):(\d\d)(?!\d)/.exec(line);
        const lead = d && /^\s*(\d{6,12})(?=\s)/.exec(line), t = lead ? time(d[3], d[2], d[1], d[4], d[5], d[6]) : 0;
        if (!t || lead[0].length > d.index) { odd++; continue; }
        // After the dates come the Windows account, the kind of session and a number for the session.
        const id = lead[1], name = tidy(line.slice(lead[0].length, d.index), 100), rest = line.slice(d.index + d[0].length).trim().split(/\s+/);
        if (/^\{?[0-9a-f]{8}-[0-9a-f-]{27}\}?$/i.test(rest[rest.length - 1])) rest.pop();
        const sort = tidy((rest.pop() || "").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase(), 40), account = tidy(rest.join(" "), 100);
        const who = where.user || account, stop = time(d[9], d[8], d[7], d[10], d[11], d[12]);
        const until = stop ? `, until ${new Date(stop * 1000).toISOString().slice(0, 19).replace("T", " ")}` : "";
        events.push({ t, kind: "remote-session", what: incoming ? "TeamViewer session came in" : "TeamViewer session went out", who,
          detail: `${incoming ? "From" : "To"} ${name ? `${name} (${id})` : id}${until}${sort ? ", " + sort : ""}${account && account.toLowerCase() !== who.toLowerCase() ? ", Windows account " + account : ""}`, from: `${where.name}, line ${n}` });
      }
      if (!events.length && !/teamviewer/i.test(where.folder)) return null;
      if (events.length) out.notes.push("TeamViewer writes these times in UTC." + (incoming ? " The name is the one the other side chose for itself, so it proves nothing on its own." : ""));
      if (odd) out.notes.push(`${count(odd)} ${odd === 1 ? "line was" : "lines were"} not in the usual layout and could not be read.`);
      return log(out, events);
    }

    // ---- files of [sections] with name = value lines
    function sections(text) {
      const all = [];
      let now = null;
      for (const [line, n] of lines(text)) {
        const s = line.trim();
        if (!s || s[0] === "#" || s[0] === ";") continue;
        const head = /^\[(.*)\]$/.exec(s), eq = s.indexOf("=");
        if (head) { now = { name: head[1], line: n, values: new Map() }; all.push(now); }
        else if (now && eq > 0) now.values.set(s.slice(0, eq).trim().toLowerCase(), s.slice(eq + 1).trim());
      }
      return all;
    }

    // ---- rclone
    const RCLONE = [["provider", "provider"], ["user", "user"], ["host", "host"], ["url", "address"], ["endpoint", "endpoint"], ["region", "region"], ["bucket", "bucket"], ["team_drive", "shared drive"], ["drive_id", "drive id"]];
    const NEVER = /pass|token|secret|key|auth|client_id|private|credential|sas/i;
    function rclone(text, where) {
      const out = { what: "rclone settings", records: 0, notes: [] };
      for (const [line] of lines(text)) {
        const s = line.trim();
        if (!s || s[0] === "#" || s[0] === ";") continue;
        if (!s.startsWith("RCLONE_ENCRYPT_V")) break;
        out.notes.push("This rclone settings file is encrypted with a password, so the places it copies to cannot be read.");
        if (where.modified) log(out, [{ t: where.modified, kind: "transfer-setup", what: "rclone was set up", who: where.user, detail: "Its settings are encrypted", from: where.name + ", the file's modified time" }]);
        return out;
      }
      const rows = [], names = [];
      for (const s of sections(text)) {
        const sort = s.values.get("type") || "", type = /^[\w .-]{1,40}$/.test(sort) ? sort : "unknown type", name = safe(s.name, 100), said = [];
        const say = (key, label) => {
          const v = s.values.get(key);
          if (!v || NEVER.test(key)) return;
          said.push(`${label} ${key === "url" || key === "endpoint" ? safeUrl(v) : key === "host" ? hostOnly(v) : safe(v)}`);
        };
        for (const [key, label] of RCLONE) say(key, label);
        if (/^azure/i.test(type)) say("account", "account"); // for other services this is half of a sign-in
        if (type.toLowerCase() === "crypt") {
          const inner = s.values.get("remote") || "";
          // A place can be written out in full, with its passwords, where a name is expected.
          const wraps = !inner ? "another place" : /^:/.test(inner) || /^[^:]*,/.test(inner) || /[="']/.test(inner) ? "a place written out in full, not shown because it may hold a password" : safe(inner);
          said.push("encrypted, kept in " + wraps);
        }
        rows.push({ text: `${name}: ${type}${said.length ? ", " + said.join(", ") : ""}`, note: "Where the copies went" });
        names.push(`${name} (${type})`);
      }
      out.records = rows.length;
      if (!rows.length) out.notes.push("The file names no places to copy to.");
      list(out, "rclone remotes", where, source(where), rows);
      if (rows.length) out.notes.push("The file shows where rclone could copy to, not that anything was copied. Passwords and keys in it are never shown.");
      if (rows.length && where.modified) log(out, [{ t: where.modified, kind: "transfer-setup", what: "rclone was set up", who: where.user, detail: cut("Copies to " + names.join(", "), 400), from: where.name + ", the file's modified time" }]);
      return out;
    }

    // ---- setupapi.dev.log
    function device(id) {
      const parts = id.split(/[\\#]/), at = parts.findIndex((p) => /(?:^|&)Ven_/i.test(p)), vid = parts.findIndex((p) => /^VID_/i.test(p));
      const part = (s, tag) => { const m = new RegExp("(?:^|&)" + tag + "_([^&]*)", "i").exec(s); return m ? tidy(m[1].replace(/_/g, " "), 100) : ""; };
      const i = at >= 0 ? at : vid;
      if (i < 0) return { vendor: "", product: "", serial: "", own: false };
      const instance = parts[i + 1] || "", hex = at < 0;
      return { vendor: part(parts[i], hex ? "VID" : "Ven"), product: part(parts[i], hex ? "PID" : "Prod"), serial: tidy(at >= 0 ? instance.replace(/&\d+$/, "") : instance, 100), own: instance[1] !== "&", hex };
    }
    function setup(text, where) {
      const events = [], seen = new Set(), out = { what: "Windows log of devices being set up", records: 0, notes: [] };
      let id = "", last = null, sectionsSeen = 0;
      for (const [line, n] of lines(text)) {
        if (line[0] === "<") { if (last && /^<<<\s+\[Exit status: FAILURE/i.test(line)) { last.detail += ", but Windows recorded that it failed"; last = null; } continue; }
        if (line[0] !== ">" || !line.startsWith(">>>")) continue;
        const head = /^>>>\s+\[(.*)\]\s*$/.exec(line);
        if (head) {
          sectionsSeen++;
          last = null;
          const m = /^Device Install\b.*? - (.+)$/i.exec(head[1]);
          id = m && /^(?:USBSTOR\\|USB\\VID_|WPDBUSENUMROOT\\|SCSI\\Disk|SWD\\WPDBUSENUM\\)/i.test(m[1]) ? m[1].trim() : "";
          continue;
        }
        const m = id && /^>>>\s+(?:Section start )?(\d{4})\/(\d\d)\/(\d\d) (\d\d):(\d\d):(\d\d)(?:\.\d+)?(?:$|\s|: Section start)/i.exec(line);
        const t = m ? time(m[1], m[2], m[3], m[4], m[5], m[6]) : 0;
        if (!t) continue;
        const d = device(id), known = id.toUpperCase(), drive = /^USBSTOR\\/i.test(id) ? "USB drive" : "Device";
        const name = d.hex ? `Vendor ${d.vendor}, product ${d.product}` : [d.vendor, d.product].filter(Boolean).join(" ") || tidy(id, 200);
        last = { t, kind: "usb", what: `${drive} ${seen.has(known) ? "set up again" : "first set up"}`, detail: name + (d.serial ? `, serial number ${d.serial}${d.own ? "" : " (made up by Windows: it has none of its own)"}` : ""),
          from: `${where.name}, line ${n}`, vendor: d.vendor, product: d.product, serial: d.serial, local: true };
        events.push(last);
        seen.add(known);
        id = "";
      }
      if (!sectionsSeen && !/(?:^|\\)inf$/i.test(where.folder)) return null;
      out.records = sectionsSeen;
      out.notes.push(events.length ? "These times are the machine's own local time and the file does not say which time zone, so they can be hours away from UTC." : "The log has no storage or portable device being set up.");
      if (events.length) out.notes.push("Windows starts a new log when this one is full, so an earlier setup of the same device can be in an older one.");
      return log(out, events);
    }

    // ---- hosts
    function hosts(text, where) {
      const rows = [], away = [], out = { what: "Windows hosts file", records: 0, notes: [] };
      for (const [line] of lines(text)) {
        const parts = line.split("#")[0].trim().split(/\s+/), address = parts.shift();
        if (!/^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:.]*:[0-9a-f:.]*(?:%\w+)?)$/i.test(address)) continue;
        out.records++;
        const own = /^(?:127\.|::1$|0\.0\.0\.0$|::$)/.test(address);
        const names = parts.filter((p) => !(own && /^localhost(?:\.localdomain)?$/i.test(p)));
        if (!names.length) continue;
        const row = { text: tidy(address + " " + names.join(" "), 300), note: "Sends this name somewhere else" };
        // A long list is mostly names that are blocked. The ones sent to a real address come first.
        (own ? rows : away).push(row);
      }
      if (!rows.length && !away.length) out.notes.push("The hosts file has nothing added to it.");
      list(out, "hosts file entries", where, source(where), away.concat(rows));
      return out;
    }

    // ---- saved Remote Desktop connections
    function rdp(text, where) {
      const v = new Map(), KEEP = ["full address", "alternate full address", "username", "gatewayhostname"];
      let settings = 0;
      for (const [line] of lines(text)) {
        const m = /^\s*([^:]{1,60}):([isb]):(.*)$/i.exec(line);
        if (!m) continue;
        settings++;
        const name = m[1].trim().toLowerCase();
        if (KEEP.includes(name) && m[3].trim()) v.set(name, tidy(m[3]));
      }
      if (!settings) return null;
      const out = { what: "Saved Remote Desktop connection", records: settings, notes: [] };
      list(out, "Saved Remote Desktop connection", where, source(where), KEEP.filter((k) => v.has(k)).map((k) => `${k}: ${v.get(k)}`));
      const host = v.get("full address") || v.get("alternate full address") || "";
      if (!host) out.notes.push("This saved connection names no computer.");
      else if (where.modified) log(out, [{ t: where.modified, kind: "rdp-out", what: "Remote Desktop connection saved", who: where.user, detail: `To ${host}${v.get("username") ? " as " + v.get("username") : ""}`, host, from: where.name + ", the file's modified time" }]);
      if (host) out.notes.push("A saved connection does not show that it was used.");
      return out;
    }

    // ---- OpenSSH
    const KEY = /^(?:ssh|ecdsa|sk-ssh|sk-ecdsa)-[a-z0-9@.-]{1,60}$/i;
    function knownHosts(text, where) {
      const found = new Map(), out = { what: "OpenSSH list of servers", records: 0, notes: [] };
      let hashed = 0;
      for (const [line] of lines(text)) {
        const f = line.trim().split(/\s+/), mark = f[0] && f[0][0] === "@" ? f.shift() : "";
        if (!f[0] || f[0][0] === "#" || !KEY.test(f[1] || "")) continue;
        out.records++;
        if (f[0][0] === "|") { hashed++; continue; }
        const name = tidy(f[0], 200) + (mark === "@revoked" ? " (marked as no longer trusted)" : ""), sorts = found.get(name) || new Set();
        sorts.add(f[1]);
        found.delete(name); // a server seen again moves to the newest end
        found.set(name, sorts);
      }
      if (hashed) out.notes.push(`${count(hashed)} ${hashed === 1 ? "entry has its server's name" : "entries have their servers' names"} scrambled, so ${hashed === 1 ? "it is" : "they are"} counted and not listed.`);
      if (!out.records) out.notes.push("The file names no servers.");
      list(out, "SSH servers this account connected to", where, source(where), [...found].reverse().map(([name, sorts]) => `${name}, key type ${[...sorts].join(", ")}`));
      return out;
    }
    // Takes off the options in front of a key. They can hold spaces inside quotes.
    function afterOptions(s) {
      let quoted = false;
      for (let i = 0; i < s.length; i++) {
        if (s[i] === "\\" && quoted) i++;
        else if (s[i] === '"') quoted = !quoted;
        else if (!quoted && /\s/.test(s[i])) return s.slice(i).trim();
      }
      return "";
    }
    function authorized(text, where) {
      const rows = [], out = { what: "OpenSSH list of keys allowed to sign in", records: 0, notes: [] };
      for (const [line] of lines(text)) {
        let s = line.trim();
        if (!s || s[0] === "#") continue;
        if (!KEY.test(s.split(/\s+/, 1)[0])) s = afterOptions(s);
        const f = s.split(/\s+/);
        if (!KEY.test(f[0]) || !f[1]) continue;
        out.records++;
        // A key broken by a space would leave a piece of itself where the comment is, and a damaged line its options.
        const rest = f.slice(2), comment = rest.some((p) => /"/.test(p) || KEY.test(p)) ? HIDDEN : safe(rest.filter((p) => !/^[A-Za-z0-9+/=]{30,}$/.test(p)).join(" "));
        rows.push({ text: `${f[0]}, ${comment ? "comment " + comment : "no comment"}`, note: "Lets its holder sign in without a password" });
      }
      if (!rows.length) out.notes.push("The file lets no key sign in.");
      else if (where.name.toLowerCase() === "administrators_authorized_keys") out.notes.push("These keys can sign in as any administrator of the machine.");
      list(out, "Keys allowed to sign in by SSH", where, source(where), rows.reverse());
      return out;
    }

    // ---- FileZilla and WinSCP
    // The user of a cloud store is half of its sign-in, so a user is only shown for the protocols where it is a name.
    function server(name, host, port, protocol, user, named) {
      return tidy(`${name && name !== host ? safe(name) + ": " : ""}${host}${port ? ", port " + port : ""}, ${protocol}` + (!user ? "" : named ? ", user " + safe(user) : ", its user is not shown"), 400);
    }
    const FILEZILLA = { 0: "FTP", 1: "SFTP", 3: "FTPS", 4: "FTPS", 6: "FTP without encryption", 7: "S3", 9: "WebDAV" };
    function filezilla(text, where) {
      if (!/<FileZilla/i.test(text.slice(0, 2000)) && !/filezilla/i.test(where.folder)) return null;
      const rows = [], recent = where.name.toLowerCase() === "recentservers.xml", out = { what: recent ? "FileZilla recent servers" : "FileZilla saved sites", records: 0, notes: [] };
      const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
      let close = 0;
      for (let at = text.indexOf("<Server>"); at >= 0 && rows.length < 20000;) {
        const next = text.indexOf("<Server>", at + 8);
        if (close >= 0 && close < at) close = text.indexOf("</Server>", at);
        const whole = close >= 0 && (next < 0 || close < next), block = text.slice(at, Math.min(whole ? close : next < 0 ? text.length : next, at + 20000));
        const get = (tag) => { const m = new RegExp(`<${tag}(?: [^<>]{0,100})?>([^<]{0,1000})</${tag}>`).exec(block); return m ? tidy(m[1].replace(/&(amp|lt|gt|quot|apos);/g, (_, e) => ENT[e])) : ""; };
        const host = hostOnly(get("Host")), number = get("Protocol"), port = get("Port");
        if (host) { out.records++; rows.push(server(get("Name"), host, /^\d{1,5}$/.test(port) ? port : "", FILEZILLA[number] || (/^\d{1,3}$/.test(number) ? "protocol number " + number : "protocol not given"), get("User"), /^[013469]$/.test(number))); }
        at = next;
      }
      if (!rows.length) out.notes.push("The file names no servers.");
      else out.notes.push(recent ? "These are servers someone connected to from the quick connect bar." : "A saved site does not show that it was used.");
      list(out, out.what, where, source(where), rows);
      return out;
    }
    const WINSCP = { 0: "SCP", 1: "SFTP", 2: "SFTP", 5: "FTP", 6: "WebDAV", 7: "S3" };
    function winscp(text, where) {
      const rows = [], out = { what: "WinSCP settings", records: 0, notes: [] };
      const plain = (s) => { try { return decodeURIComponent(s); } catch (e) { return s; } };
      const all = sections(text);
      if (!all.length) return null;
      for (const s of all) {
        const m = /^Sessions\\(.*)$/i.exec(s.name), host = m ? hostOnly(plain(s.values.get("hostname") || "")) : "";
        if (!host) continue;
        out.records++;
        const sort = s.values.get("fsprotocol") || "1", port = s.values.get("portnumber") || "", ftps = +(s.values.get("ftps") || 0) > 0;
        // A session made without a name is called user@server.
        rows.push(server(sort === "7" ? "" : tidy(plain(m[1]).replace(/^\uFEFF/, "").replace(/^([^@:/]*):[^@]*@/, "$1@")), host, /^\d{1,5}$/.test(port) ? port : "", sort === "5" && ftps ? "FTPS" : WINSCP[sort] || "protocol not known", plain(s.values.get("username") || ""), /^[01256]$/.test(sort)));
      }
      if (!rows.length) out.notes.push("The file has no saved sites.");
      else out.notes.push("A saved site does not show that it was used. WinSCP leaves out a port that is the usual one for SSH.");
      list(out, "WinSCP saved sites", where, source(where), rows);
      return out;
    }

    // ---- times
    // The time a line starts with, in the ways logs write one: { t, end, zoned }, or null. ``t`` is as written unless
    // the line gives its own time zone. ``order`` is "dmy" or "mdy" for a date like 03/04/2026, ``now`` is about when
    // the file was last written, for the logs that leave the year out.
    const LEAD = /\s{0,40}(?:<\d{1,3}>|\[\s{0,6}\d{1,7}(?:\/\s{0,6}\d{1,7})?\]\s{1,5}|\d{1,7}\s{1,5}(?=\d{4}-\d\d-\d\d)|(?:trace|debug|info|notice|warn(?:ing)?|error|fatal|critical)\s{1,8}|\{"@?(?:time|ts|t|timestamp)"\s?:\s?"|(?:time|ts|t)="?|\[)?/iy;
    const ISO = /(\d{4})([-\/.])(\d\d?)\2(\d\d?)(?:[T ]|, ?|_)(\d\d?):(\d\d)(?::(\d\d))?(?:[.,:]\d{1,9})?(?:\s?(Z|UTC|GMT|[+-](?:0\d|1[0-4]):?(?:00|15|30|45))(?!\d))?/y;
    const DAY = /(\d\d?)([-\/.])(\d\d?)\2(\d{4}),?\s{1,3}(\d\d?):(\d\d)(?::(\d\d)(?:[.,]\d{1,9})?)?(?:\s?([AP])\.?M)?/iy;
    const MONTH = /(?:(?:mon|tue|wed|thu|fri|sat|sun)[a-z]{0,6},?\s)?(?:([a-z]{3})\s{1,2}(\d\d?)|(\d\d?)[ -]([a-z]{3}))(?:[, -]{1,2}(\d{4}))?,?\s(\d\d):(\d\d):(\d\d)(?:\.\d{1,9})?(?:\s(\d{4})(?!\d))?/iy;
    const PACKED = /(20\d\d)(\d\d)(\d\d)[-T ]?(\d\d):?(\d\d):?(\d\d)(?!\d)/y, SHORT = /(\d\d)(\d\d)(\d\d) (\d\d):(\d\d):(\d\d)(?!\d)/y;
    const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    const from12 = (h, half) => (half ? (+h % 12) + (/p/i.test(half) ? 12 : 0) : +h);
    const offsetOf = (z) => { const m = /^([+-])(\d\d):?(\d\d)$/.exec(z || ""); return m ? (m[1] === "-" ? -1 : 1) * (+m[2] * 3600 + +m[3] * 60) : 0; };
    // The year for a date without one: the latest that is not after ``now``.
    function yearless(mo, d, h, mi, s, now) {
      if (!now) return 0;
      for (let y = new Date(now * 1000).getUTCFullYear() + 1, k = 0; k < 6; k++, y--) { const t = time(y, mo, d, h, mi, s); if (t && t <= now + 86400) return t; }
      return 0;
    }
    function stamp(line, order, now) {
      LEAD.lastIndex = 0;
      const lead = LEAD.exec(line), at = lead ? lead[0].length : 0;
      const digit = (c) => c >= 48 && c <= 57, c = line.charCodeAt(at), run = (rx) => { rx.lastIndex = at; return rx.exec(line); };
      if (digit(c)) {
        let m = run(ISO);
        if (m) { const t = time(m[1], m[3], m[4], m[5], m[6], m[7]); return t ? { t: t - offsetOf(m[8]), end: ISO.lastIndex, zoned: !!m[8] } : null; }
        m = run(DAY);
        if (m) {
          const first = order === "mdy" || (order !== "dmy" && !!m[8]), t = first ? time(m[4], m[1], m[3], from12(m[5], m[8]), m[6], m[7]) : time(m[4], m[3], m[1], from12(m[5], m[8]), m[6], m[7]);
          return t ? { t, end: DAY.lastIndex, zoned: false, either: +m[1] < 13 && +m[3] < 13 && m[1] !== m[3], big: +m[1] > 12 ? "dmy" : +m[3] > 12 ? "mdy" : "" } : { t: 0, end: DAY.lastIndex, zoned: false, big: +m[1] > 12 ? "dmy" : +m[3] > 12 ? "mdy" : "" };
        }
        m = run(PACKED);
        if (m) { const t = time(m[1], m[2], m[3], m[4], m[5], m[6]); if (t) return { t, end: PACKED.lastIndex, zoned: false }; }
        m = run(SHORT);
        if (m) { const t = time("20" + m[1], m[2], m[3], m[4], m[5], m[6]); return t ? { t, end: SHORT.lastIndex, zoned: false } : null; }
      }
      const m = run(MONTH), mo = m ? MONTHS.indexOf((m[1] || m[4]).toLowerCase()) + 1 : 0;
      if (!mo) return null;
      const year = m[5] || m[9], d = m[2] || m[3], t = year ? time(year, mo, d, m[6], m[7], m[8]) : yearless(mo, d, m[6], m[7], m[8], now);
      return t ? { t, end: MONTH.lastIndex, zoned: false, yearless: !year } : null;
    }
    // Whether a file's dates have the day or the month first. One number over 12 settles it.
    function dayOrder(text) {
      let n = 0;
      for (const [line] of lines(text)) { const s = stamp(line); if (s && s.big) return s.big; if (++n >= 5000) break; }
      return "";
    }
    const clock = (t) => new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ");

    // The lines of a large log with something wanted in them, each once, with its number.
    function* hits(text, wanted) {
      let at = 0, n = 1;
      wanted.lastIndex = 0;
      for (let hit = wanted.exec(text); hit; hit = wanted.exec(text)) {
        for (let i = text.indexOf("\n", at); i >= 0 && i < hit.index; i = text.indexOf("\n", at)) { n++; at = i + 1; }
        let end = text.indexOf("\n", hit.index);
        if (end < 0) end = text.length;
        yield [text.slice(at, Math.min(end, at + MOST.line)).replace(/\r$/, ""), n];
        wanted.lastIndex = end;
      }
    }
    function lineCount(text) {
      let n = 0;
      for (let at = 0; at < text.length; n++) { const i = text.indexOf("\n", at); if (i < 0) { n++; break; } at = i + 1; }
      return n;
    }
    // The first and last times in a log, from the lines at each end of it.
    function span(text, order, now) {
      let first = null, last = null, n = 0;
      for (const [line] of lines(text.slice(0, 400000))) { const s = stamp(line, order, now); if (s && s.t) { first = s; break; } if (++n > 2000) break; }
      const tail = text.slice(-400000).split("\n");
      for (let i = tail.length - 1; i >= 0 && i > tail.length - 2000 && !last; i--) { const s = stamp(tail[i].slice(0, 400), order, now); if (s && s.t) last = s; }
      return first && last ? { from: Math.min(first.t, last.t), to: Math.max(first.t, last.t), zoned: first.zoned && last.zoned } : null;
    }

    // ---- logs of remote access tools
    const LOCAL = "These times are the machine's own local time, so they can be hours away from UTC.";
    const ASSUMED = "No public description of this log says which time zone it uses. It is read as the machine's local time, so a time here can be hours out.";
    const start = (what, text) => ({ what, records: lineCount(text), notes: [] });
    const session = (t, what, where, n, more) => ({ t, kind: "remote-session", what, who: where.user, from: `${where.name}, line ${n}`, ...more });
    // An address as it is written with a port, in or out of brackets: { host, port }.
    function address(s) {
      const m = /^\[?(?:::ffff:)?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:.]*)\]?(?::{1,2}(\d{1,5}))?$/i.exec(s.trim());
      return m ? { host: m[1], port: m[2] || "" } : null;
    }
    const inside = (host) => /^(?:10\.|127\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|::1$|f[cde][0-9a-f]{2}:)/i.test(host);
    // The same thing said again within ``apart`` seconds is one event.
    function once(apart) {
      const seen = new Map();
      return (t, key) => { const was = seen.get(key); seen.set(key, t); if (seen.size > 50000) seen.clear(); return was === undefined || Math.abs(t - was) > apart; };
    }
    // How many times each thing was seen, the most often first, as rows of a list.
    function counted(map, note) {
      return [...map].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([text, n]) => ({ text: `${text}: ${count(n)} ${n === 1 ? "time" : "times"}`, note }));
    }
    const add = (map, key) => { if (map.size < 100000 || map.has(key)) map.set(key, (map.get(key) || 0) + 1); };

    // A file that is known by its name, but whose lines nobody has described in public.
    function known(what, more) {
      return (text, where) => {
        const out = start(what, text), order = dayOrder(text.slice(0, 200000)), s = span(text, order, where.modified);
        if (s) { out.from = s.from; out.to = s.to; }
        out.notes.push((more ? more + " " : "") + `Trawl knows this file by its name but not how its lines are laid out, so nothing in it was turned into events. Open it and read it.`);
        if (s) out.notes.push(`Its lines run from ${clock(s.from)} to ${clock(s.to)}${s.zoned ? " UTC" : ", as the file writes them: it does not say which time zone that is"}.`);
        return out;
      };
    }

    // TeamViewer's own log. A session that came in is said over several lines: the session, then who took part.
    function teamviewerLog(text, where) {
      const out = start("TeamViewer log", text), events = [], seen = new Map(), fresh = once(120);
      const wanted = /^Start: |CreatePassiveSession|AddParticipant: \[|CheckIfConnectionIsAllowed: Partner|RunAuthenticationMethod: |Trying connection to |punch received a=|(?:Write|Send) file |(?:Download|Upload) from "/gm;
      let zone = null, now = null, local = false, way = "";
      for (const [line, n] of hits(text, wanted)) {
        const head = /^Start:\s{1,40}\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d(?:\.\d+)? \(UTC([+-])(\d{1,2})(?::?(\d\d))?\)/.exec(line);
        if (head) { zone = (head[1] === "-" ? -1 : 1) * (+head[2] * 3600 + +(head[3] || 0) * 60); continue; }
        const m = /^(\d{4})\/(\d\d)\/(\d\d) (\d\d):(\d\d):(\d\d)(?:\.\d+)?\s(.*)$/.exec(line), at = m ? time(m[1], m[2], m[3], m[4], m[5], m[6]) : 0;
        if (!at) continue;
        const t = at - (zone || 0), said = m[7], own = zone === null ? { local: true } : {}, make = (what, more) => { if (zone === null) local = true; const e = session(t, what, where, n, { ...more, ...own }); events.push(e); return e; };
        let g;
        if ((g = /CreatePassiveSession\(\): incoming session via ([^\s,]{1,200})/.exec(said))) {
          const via = address(g[1]);
          now = { t, e: make("TeamViewer session came in", { detail: "From a partner the log does not name near this line", ...(via ? { host: via.host } : {}) }) };
          if (way) { now.e.detail += way; way = ""; }
        } else if ((g = /AddParticipant: \[(\d{1,12}),-?\d+\] type=(\d) name=(.{0,200})/.exec(said))) {
          // 3 is the machine being controlled, 6 the one in control.
          if (g[2] !== "6" || !now || t - now.t > 300 || now.id) continue;
          now.id = g[1];
          now.e.detail = now.e.detail.replace("From a partner the log does not name near this line", `From ${tidy(g[3], 100) || "an unnamed computer"} (${g[1]})`);
        } else if ((g = /CheckIfConnectionIsAllowed: Partner (\d{1,12}) \((.{0,100}?)\) not whitelisted/.exec(said))) {
          make("TeamViewer session turned away", { detail: `From ${tidy(g[2], 100)} (${g[1]}), not on this machine's list of allowed partners` });
        } else if ((g = /RunAuthenticationMethod: authentication using (\w{1,20}) password was (successful|denied)/.exec(said))) {
          const sort = g[1] === "fixed" ? "the fixed password, which needs nobody at the machine" : `the ${g[1] === "dynamic" ? "changing" : g[1]} password shown on its screen`;
          if (g[2] === "denied") make("TeamViewer session turned away", { detail: `The password given was wrong. The one asked for was ${g[1] === "fixed" ? "the fixed one" : "the one shown on the screen"}` });
          else if (now && t - now.t <= 300 && !/let in by/.test(now.e.detail)) now.e.detail += ", let in by " + sort;
          else way = ", let in by " + sort;
        } else if ((g = /Trying connection to (\d{6,12})\b/.exec(said))) {
          if (fresh(t, g[1])) make("TeamViewer session went out", { detail: `To ${g[1]}. The line says it was tried, not that it worked` });
        } else if ((g = /punch received a=([^\s,]{3,60}?):?(?:\s|$)/.exec(said))) {
          const a = address(g[1].replace(/:$/, ""));
          if (a) add(seen, a.host);
        } else if ((g = /\b(Write|Send) file (.{1,1000})$/.exec(said))) {
          make(`TeamViewer file transfer ${g[1] === "Write" ? "to" : "from"} this machine`, { path: tidy(g[2], 1000), detail: g[1] === "Write" ? "The file was written here" : "The file was sent from here" });
        } else if ((g = /\b(Download|Upload) from "([^"]{1,1000})" to "([^"]{1,1000})"(?: \(([^)]{1,30})\))?/.exec(said))) {
          make("TeamViewer file transfer", { path: tidy(g[1] === "Download" ? g[3] : g[2], 1000), detail: cut(`${g[1]} from ${tidy(g[2], 180)} to ${tidy(g[3], 180)}${g[4] ? ", " + g[4] : ""}`, 400) });
        }
      }
      if (seen.size) list(out, "Addresses in the TeamViewer log", where, source(where), counted(seen, "A computer TeamViewer tried to reach directly"));
      out.notes.push(!events.length ? "The log has no session and no file transfer that Trawl can read." : local ? "This log does not say its time zone near its start. " + LOCAL : "The log gives its own time zone, so its times were turned into UTC.");
      if (seen.size) out.notes.push("The addresses are those of computers TeamViewer spoke to directly. The log does not say which session each belongs to, or which way it went.");
      if (events.length) out.notes.push("A partner's name is the one the other computer chose for itself, so it proves nothing on its own.");
      return log(out, events);
    }

    // Splashtop's log has no year, so it is counted back from when the file was last written.
    function splashtop(text, where) {
      const out = start("Splashtop log", text), events = [], fresh = once(5);
      const wanted = /ok, client \(|disp name |public IP |(?:Upload|Download)Request, /g;
      let last = null, near = { t: 0 }, undated = 0;
      const about = (e, x) => { if (x.name && !e.name) e.name = x.name; if (x.ip && !e.ip) e.ip = x.ip; };
      for (const [line, n] of hits(text, wanted)) {
        const m = /^\s{0,10}(?:<\d{1,3}>)?([A-Z][a-z]{2})\s{1,3}(\d{1,2})\s(\d\d):(\d\d):(\d\d)(?:\.\d+)?\s(.*)$/.exec(line), mo = m ? MONTHS.indexOf(m[1].toLowerCase()) + 1 : 0;
        if (!mo) continue;
        const t = yearless(mo, m[2], m[3], m[4], m[5], where.modified), said = m[6];
        if (!t) { undated++; continue; }
        let g;
        if ((g = /\[Auth(?:-L)?\][^(]{0,20}ok, client \(([^()]{0,100})\)/.exec(said))) {
          const e = { t, n, computer: tidy(g[1], 100), name: "", ip: "" };
          if (last && last.computer === e.computer && t - last.t < 60) continue;
          if (t - near.t <= 60) about(e, near);
          near = { t: 0 };
          events.push(last = e);
        } else if ((g = /disp name (.{1,100})$/.exec(said)) || (g = /Got client \d{1,9} public IP ([0-9a-f.:]{3,45})/i.exec(said))) {
          const x = /public IP/.test(g[0]) ? { t, ip: g[1].replace(/[.:]+$/, "") } : { t, name: tidy(g[1], 100) };
          if (last && t - last.t <= 60 && !(x.ip ? last.ip : last.name)) about(last, x);
          else near = t - near.t <= 60 ? { ...near, ...x } : x;
        } else if ((g = /\[FTC\] (?:On)?(Upload|Download)Request, .{0,200}?filePath\[([^\]]{1,1000})\]/.exec(said))) {
          if (fresh(t, g[1] + g[2])) events.push({ t, n, way: g[1] === "Upload" ? "to" : "from", path: tidy(g[2], 1000) });
        }
      }
      const said = events.map((e) => (e.path ? session(e.t, `Splashtop file transfer ${e.way} this machine`, where, e.n, { path: e.path, detail: "Asked for in Splashtop's file transfer window", local: true })
        : session(e.t, "Splashtop session came in", where, e.n, { detail: `From the computer ${e.computer || "(no name given)"}${e.ip ? ", address " + e.ip : ""}${e.name ? ", Splashtop account " + e.name : ""}`, ...(e.ip ? { host: e.ip } : {}), local: true })));
      if (undated) out.notes.push(`${count(undated)} ${undated === 1 ? "line has" : "lines have"} a day and a time but no year, and this file's own time is not known, so ${undated === 1 ? "it was" : "they were"} left out.`);
      if (said.length) out.notes.push("Splashtop leaves the year out of this log. It was worked out from when the file was last written.", ASSUMED);
      else if (!undated) out.notes.push("The log has no session and no file transfer that Trawl can read.");
      return log(out, said);
    }
    function splashtopFiles(text, where) {
      const out = start("Splashtop list of files sent", text), events = [];
      let odd = 0;
      for (const [line, n] of lines(text)) {
        if (!line.trim()) continue;
        const m = /^\s{0,10}(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)\s{1,5}(.*)$/.exec(line), t = m ? time(m[1], m[2], m[3], m[4], m[5], m[6]) : 0;
        const end = t ? /\s([\d.,]{1,20}) ?([KMG]?B)\s{1,3}(Upload|Download)(?:ed)? Completed\s{0,3}(.{0,100}?)\s{0,3}\(([0-9a-f.:]{3,45})\)\s*$/i.exec(m[7]) : null;
        if (!end) { odd++; continue; }
        events.push(session(t, `Splashtop file transfer ${/^u/i.test(end[3]) ? "to" : "from"} this machine`, where, n, { path: tidy(m[7].slice(0, end.index), 1000), detail: `${end[1]} ${end[2]}${end[4] ? ", by " + tidy(end[4], 100) : ""}, address ${end[5]}`, host: end[5], local: true }));
      }
      if (events.length) out.notes.push("An upload is taken to be a file sent to this machine, and a download one taken from it.", ASSUMED);
      if (odd) out.notes.push(`${count(odd)} ${odd === 1 ? "line was" : "lines were"} not in the usual layout and could not be read.`);
      return log(out, events);
    }

    // The public descriptions of these four give the words in a line, but not all of the line around them.
    const PARTLY = "Only some of the words in this log have been described in public, so a session can be missing here. Open the file to check.";
    function wordsLog(what, wanted, read, notes) {
      return (text, where) => {
        const out = start(what, text), events = [], order = dayOrder(text.slice(0, 200000)), fresh = once(60);
        for (const [line, n] of hits(text, wanted)) {
          const s = stamp(line, order, where.modified);
          if (!s || !s.t) continue;
          const e = read(line.slice(s.end), where, s);
          if (e && fresh(s.t, e.what + e.detail + (e.path || ""))) events.push(session(s.t, e.what, where, n, { ...(notes.utc || s.zoned ? {} : { local: true }), ...e }));
        }
        if (!events.length) { const s = span(text, order, where.modified); if (s) { out.from = s.from; out.to = s.to; } out.notes.push("The log has no session that Trawl can read."); }
        else if (notes.time) out.notes.push(notes.time);
        for (const x of notes.more || []) out.notes.push(x);
        return log(out, events);
      };
    }
    const ENDED = /disconnect|clos|listen|stop|wait|shut|error|fail/i;
    const supremo = wordsLog("Supremo log", /connected with id|\[incoming\]|(?:received|sent) file/gi, (said) => {
      let g;
      if ((g = /\b(received|sent) file\b[\s:]{0,5}["']?([^"'\r\n]{0,1000})/i.exec(said))) return { what: `Supremo file transfer ${/^r/i.test(g[1]) ? "to" : "from"} this machine`, detail: `Supremo wrote "${g[1].toLowerCase()} file"`, path: tidy(g[2], 1000) };
      if ((g = /connected with id[\s:=]{0,5}(\d[\d ]{3,14}\d)/i.exec(said))) return { what: "Supremo session went out", detail: "To Supremo number " + g[1].replace(/ /g, "") };
      if ((g = /\[incoming\](.*)$/i.exec(said)) && !ENDED.test(g[1])) { const ip = /(?:\d{1,3}\.){3}\d{1,3}/.exec(g[1]), who = safe(g[1].replace(/^[\s:-]+/, ""), 120); return { what: "Supremo session came in", detail: who ? `The log says: ${who}` : "The line does not say who it was", ...(ip ? { host: ip[0] } : {}) }; }
      return null;
    }, { time: ASSUMED, more: [PARTLY] });
    const ammyy = wordsLog("Ammyy Admin log", /passed authorization/gi, (said) => {
      const g = /passed authorization.{0,40}?remoteid\s?[=:]\s?(\d{3,14})/i.exec(said);
      return g && { what: "Ammyy Admin session came in", detail: "From Ammyy number " + g[1] };
    }, { time: LOCAL, more: [PARTLY] });
    const action1 = wordsLog("Action1 log", /REMOTE_SESSION_CONNECT|Loaded instance Deploy App/g, (said) => {
      const g = /Loaded instance Deploy App:\s{0,5}(.{1,200})$/.exec(said);
      return g ? { kind: "installed", what: "Action1 was told to install a program", detail: tidy(g[1].replace(/["\]},]+$/, ""), 200) } : { what: "Action1 session came in", detail: "The line does not say who it was" };
    }, { utc: true, time: "Action1 writes these times in UTC.", more: [PARTLY] });
    const level = wordsLog("Level log", /terminal\/start|Capturing whole desktop/g, (said) => ({ what: "Level session came in", detail: /terminal/.test(said) ? "A command window was opened on this machine through Level" : "The screen was being watched through Level" }), { utc: true, time: "Level writes these times in UTC.", more: [PARTLY] });
    const logmein = wordsLog("LogMeIn log", /successfully logged on from|remote control session started|file sharing ticket/gi, (said) => {
      const ip = /from IP addres{1,2}(?:\(s\))?:? {0,3}([0-9a-f.:]{3,45})/i.exec(said), a = ip && address(ip[1].replace(/[.:]+$/, "")), g = /- {0,3}(?:user )?([^-]{1,80}?) has successfully logged on/i.exec(said);
      if (/file sharing ticket/i.test(said)) return { what: "LogMeIn file transfer", detail: "A link to download a file from this machine was made" };
      return { what: /control session/i.test(said) ? "LogMeIn session came in" : "LogMeIn sign-in came in", detail: `${a ? "From " + a.host : "The line gives no address"}${g ? ", as " + tidy(g[1], 80) : ""}`, ...(a ? { host: a.host } : {}) };
    }, { time: ASSUMED, more: [PARTLY] });
    const tightvnc = wordsLog("TightVNC server log", /Incoming rfb connection from /gi, (said) => {
      const g = /Incoming rfb connection from ([0-9a-f.:]{3,45})/i.exec(said), a = g && address(g[1].replace(/:$/, ""));
      return a && { what: "TightVNC connection came in", detail: "From " + a.host, host: a.host };
    }, { time: ASSUMED, more: ["TightVNC writes the line before it asks for the password, so it does not show that the caller got in."] });
    const ultravnc = wordsLog("UltraVNC list of connections", /Connection received from|Invalid attempt from/gi, (said) => {
      const g = /(Connection received|Invalid attempt) from (?:client )?([^\s()]{1,120})/i.exec(said), a = g && address(g[2]);
      if (!g) return null;
      return { what: /^i/i.test(g[1]) ? "UltraVNC session turned away" : "UltraVNC session came in", detail: `From ${a ? a.host : tidy(g[2], 100)}${/^i/i.test(g[1]) ? ", wrong sign-in" : ""}`, ...(a ? { host: a.host } : {}) };
    }, { time: LOCAL });

    function realvnc(text, where) {
      const out = start("RealVNC server log", text), events = [], open = new Map();
      for (const [line, n] of hits(text, /Connections: (?:connected|authenticated|disconnected)/g)) {
        const s = stamp(line), g = /Connections: (connected|authenticated|disconnected):? {0,3}(\S{3,60}?)::(\d{1,5})\b(.*)$/.exec(line), a = g && address(g[2]);
        if (!s || !s.t || !a) continue;
        const key = a.host + " " + g[3], more = { detail: "From " + a.host, host: a.host };
        if (g[1] === "connected") { const e = session(s.t, "RealVNC connection came in", where, n, more); open.set(key, e); events.push(e); }
        else if (g[1] === "authenticated") {
          const who = /\bas ([^\s(,]{1,80})/.exec(g[4]), e = open.get(key);
          const said = { what: "RealVNC session came in", detail: `From ${a.host}, signed in${who ? " as " + tidy(who[1], 80) : ""}` };
          if (e) Object.assign(e, said); else events.push(session(s.t, said.what, where, n, { ...more, detail: said.detail }));
          open.delete(key);
        } else if (open.has(key) && /auth|denied|password/i.test(g[4])) { Object.assign(open.get(key), { what: "RealVNC session turned away", detail: `From ${a.host}, not signed in` }); open.delete(key); }
        if (open.size > 50000) open.clear();
      }
      out.notes.push(events.length ? "RealVNC writes these times in UTC. A connection with no sign-in after it did not get as far as the screen." : "The log has no connection that Trawl can read.");
      return log(out, events);
    }

    // Each row has a time, a number and what the program calls the event. The direction of the older one is only a word.
    function ultraviewer(text, where) {
      const inward = /_in_/i.test(where.name), out = start(inward ? "UltraViewer list of sessions that came in" : "UltraViewer list of connections", text), events = [], order = dayOrder(text);
      let odd = 0, either = false;
      for (const [line, n] of lines(text)) {
        if (!line.trim()) continue;
        const parts = line.split("|").map((p) => p.trim());
        let s = null, id = "", way = inward ? "in" : "";
        const names = [];
        for (const p of parts) {
          const here = !s && stamp(p, order);
          if (here && here.t) { s = here; either = either || (here.either && !order); }
          else if (!id && /^\d[\d ]{4,14}\d$/.test(p)) id = p.replace(/ /g, "");
          else if (/^(?:in|incoming|out|outgoing)$/i.test(p)) way = /^i/i.test(p) ? "in" : "out";
          else if (p) names.push(p);
        }
        if (!s || parts.length < 2) { odd++; continue; }
        const other = id ? `UltraViewer number ${id}${names[0] ? ` (${safe(names[0], 80)})` : ""}` : names[0] ? safe(names[0], 80) : "a computer the line does not name";
        events.push(session(s.t, way === "in" ? "UltraViewer session came in" : way === "out" ? "UltraViewer session went out" : "UltraViewer connection, with no direction given", where, n, { detail: `${way === "in" ? "From" : way === "out" ? "To" : "With"} ${other}`, local: true }));
      }
      if (events.length) out.notes.push(ASSUMED, "UltraViewer does not write down the other computer's address.");
      if (either) out.notes.push("Every date in this file could be read with the day or the month first. The month is taken to be first, which is how the program is described as writing it.");
      if (odd) out.notes.push(`${count(odd)} ${odd === 1 ? "line was" : "lines were"} not in the usual layout and could not be read.`);
      return log(out, events);
    }

    // Remote Utilities (and its Russian twin, RMS) writes its log as a web page: one table row for each event.
    function remoteUtilities(text, where) {
      const out = { what: "Remote Utilities log", records: 0, notes: [] }, events = [], fresh = once(60);
      const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', nbsp: " " };
      let n = 0;
      for (const [raw] of lines(text.replace(/\r?\n/g, " ").replace(/<(?:\/tr|br ?\/?)>/gi, "\n"))) {
        n++;
        const line = raw.replace(/<[^<>]{0,500}>/g, "\t").replace(/&(amp|lt|gt|quot|nbsp);/g, (_, e) => ENT[e]).replace(/\s{0,20}\t[\t ]{0,200}/g, "\t").trim();
        const m = /(?:^|\s)(\d\d)-(\d\d)-(\d{4}) (\d\d):(\d\d):(\d\d)(?:[.,]\d+)?(.*)$/.exec(line), t = m ? time(m[3], m[2], m[1], m[4], m[5], m[6]) : 0;
        if (!t) continue;
        out.records++;
        const said = m[7], ip = /(?:^|[^\d.])((?:\d{1,3}\.){3}\d{1,3})(?!\d|\.\d)/.exec(said), host = ip ? ip[1] : "";
        const make = (what, detail) => { if (fresh(t, what + detail)) events.push({ ...session(t, what, where, n, { detail, ...(host ? { host } : {}) }), from: `${where.name}, row ${n}` }); };
        const from = host ? "From " + host : "The row gives no address";
        if (/file transfer/i.test(said) && !ENDED.test(said)) make("Remote Utilities file transfer", from);
        else if (/(?:wrong|invalid|incorrect) password|access denied|authenti\w+ failed/i.test(said)) make("Remote Utilities session turned away", from + ", not let in");
        else if (/incoming .{0,40}connection|remote (?:screen|control|desktop) connection/i.test(said) && !ENDED.test(said)) make("Remote Utilities session came in", from);
      }
      out.notes.push(events.length ? "These times are read as UTC, as the public description of this log says." : "The log has no session that Trawl can read.", PARTLY);
      return log(out, events);
    }

    function rustdesk(text, where) {
      const out = start("RustDesk log", text), events = [];
      let local = false;
      for (const [line, n] of hits(text, /Connection opened from |too many consecutive wrong attempts/g)) {
        const s = stamp(line);
        if (!s || !s.t) continue;
        const own = s.zoned ? {} : { local: true }, g = /#\d{1,12} Connection opened from (\S{3,80}?)\.?\s*$/.exec(line), bad = !g && /wrong attempts.{0,200}?\bip\s?=\s?"?([0-9a-f.:\[\]]{3,60})/i.exec(line), a = (g || bad) && address((g || bad)[1].replace(/[.,]$/, ""));
        if (!a) continue;
        if (!s.zoned) local = true;
        events.push(session(s.t, g ? "RustDesk connection came in" : "RustDesk session turned away", where, n, { detail: `From ${a.host}` + (g ? "" : ", too many wrong passwords"), host: a.host, ...own }));
      }
      out.notes.push(events.length ? "RustDesk writes the line before it asks for a password, so it does not show that the caller got in." : "The log has no connection that Trawl can read. RustDesk leaves them out when it is told to log less.");
      if (events.length) out.notes.push(local ? LOCAL : "Each line gives its own time zone, so its times were turned into UTC.");
      return log(out, events);
    }

    // Commands sent to this machine by whoever runs the Atera account.
    function atera(text, where) {
      const out = start("Atera list of commands", text), events = [], order = dayOrder(text) || "dmy";
      for (const [line, n] of hits(text, /\bCommand: /g)) {
        const s = stamp(line, order), at = line.indexOf("Command: ");
        if (!s || !s.t || at > 60) continue;
        events.push({ t: s.t, kind: "process", what: "Atera ran a command on this machine", who: where.user, command: hide(line.slice(at + 9).trim()), detail: "Sent through Atera's console", from: `${where.name}, line ${n}`, local: true });
      }
      if (!events.length) return known("Atera log")(text, where);
      out.notes.push("Each command was sent to this machine by someone signed in to the Atera account that looks after it. The log also has each command's answer: open it to read them.", ASSUMED);
      return log(out, events);
    }

    function ngrok(text, where) {
      const out = start("ngrok log", text), events = [], came = new Map();
      for (const [line, n] of hits(text, /started tunnel|join connections|tunnel session started/g)) {
        const s = stamp(line), get = (k) => { const m = new RegExp(`(?:^|\\s)${k}=(?:"([^"]{0,500})"|(\\S{1,500}))`).exec(line); return m ? m[1] || m[2] || "" : ""; };
        if (!s || !s.t) continue;
        const own = s.zoned ? {} : { local: true };
        if (/started tunnel/.test(line)) { const url = safeUrl(get("url")), to = safeUrl(get("addr")); events.push(session(s.t, "ngrok tunnel opened", where, n, { kind: "tunnel", detail: `${url || "An address the line does not give"} leads to ${to || "this machine"}`, host: url.replace(/^[a-z]+:\/\//, "").replace(/[/:].*$/, ""), ...own })); }
        else if (/join connections/.test(line)) { const a = address(get("r")); if (a) { add(came, a.host); events.push(session(s.t, "ngrok connection came in", where, n, { detail: `From ${a.host}`, host: a.host, ...own })); } }
      }
      list(out, "Addresses that came in through ngrok", where, source(where), counted(came, "Came through the tunnel, past the firewall"));
      out.notes.push(events.length ? "ngrok opens a public address on the internet that leads to this machine, past its firewall." : "The log has no tunnel that Trawl can read.");
      return log(out, events);
    }
    function cloudflared(text, where) {
      const out = start("Cloudflare Tunnel log", text), events = [], fresh = once(300);
      for (const [line, n] of hits(text, /trycloudflare\.com|Starting tunnel|Registered tunnel connection|Connection [0-9a-f-]{36} registered|Unregistered tunnel connection/g)) {
        const s = stamp(line), own = s && s.zoned ? {} : { local: true };
        if (!s || !s.t) continue;
        const url = /https:\/\/([a-z0-9-]{1,80}\.trycloudflare\.com)/i.exec(line), id = /tunnelID=([0-9a-f-]{36})/i.exec(line);
        if (url && !/\bapi\./i.test(url[1])) events.push(session(s.t, "Cloudflare tunnel opened", where, n, { kind: "tunnel", detail: `https://${url[1]} leads to this machine`, host: url[1], ...own }));
        else if (id) events.push(session(s.t, "Cloudflare tunnel opened", where, n, { kind: "tunnel", detail: "Tunnel number " + id[1], ...own }));
        else if (/Unregistered/.test(line)) { if (fresh(s.t, "off")) events.push(session(s.t, "Cloudflare tunnel closed", where, n, { kind: "tunnel", detail: "The connection to Cloudflare ended", ...own })); }
        else if (/egistered/.test(line) && fresh(s.t, "on")) events.push(session(s.t, "Cloudflare tunnel connected", where, n, { kind: "tunnel", detail: "This machine was joined to Cloudflare's network", ...own }));
      }
      out.notes.push(events.length ? "cloudflared opens a way in to this machine from the internet, past its firewall. This log does not say who used it: Cloudflare's own logs do." : "The log has no tunnel that Trawl can read.");
      return log(out, events);
    }
    function tailscale(text, where) {
      const out = start("Tailscale log", text), events = [], fresh = once(300);
      for (const [line, n] of hits(text, /Accept: (?:TCP|UDP)\{|peerapi: got put|\/localapi\/v0\/file-put/g)) {
        const s = stamp(line);
        if (!s || !s.t) continue;
        const own = s.zoned ? {} : { local: true };
        let g;
        if ((g = /peerapi: got put of (\S{1,30}) in \S{1,30} from ([^\s\/]{3,60})(?:\/(\S{1,80}))?/.exec(line))) {
          const a = address(g[2]);
          events.push(session(s.t, "Tailscale file transfer to this machine", where, n, { detail: `${tidy(g[1], 30)} from ${a ? a.host : tidy(g[2], 60)}`, ...(a ? { host: a.host } : {}), ...own }));
        } else if (/file-put/.test(line)) { if (fresh(s.t, "sent")) events.push(session(s.t, "Tailscale file transfer from this machine", where, n, { detail: "A file was sent to another machine on the same Tailscale network", ...own })); }
        else if ((g = /Accept: (TCP|UDP)\{(\S{3,60}) > (\S{3,60})\}(.{0,100})/.exec(line)) && !/\bout\b/.test(g[4])) {
          const a = address(g[2]), b = address(g[3]);
          if (a && b && fresh(s.t, a.host + b.port)) events.push(session(s.t, "Tailscale connection came in", where, n, { detail: `From ${a.host}${b.port ? ` to this machine's port ${b.port}` : ""}`, host: a.host, ...own }));
        }
      }
      out.notes.push(events.length ? "Tailscale joins machines into one private network, past their firewalls. An address here is the other machine's address in that network, not on the internet." : "The log has no connection that Trawl can read. Tailscale only writes them when it is told to say more.");
      return log(out, events);
    }

    // OpenSSH's server. Windows only has this file when its settings ask for one.
    function sshd(text, where) {
      const out = start("OpenSSH server log", text), events = [], tries = new Map();
      for (const [line, n] of hits(text, /Accepted \w+|Failed \w+ for|Invalid user |close "/g)) {
        const s = stamp(line);
        if (!s || !s.t) continue;
        const own = { from: `${where.name}, line ${n}`, ...(s.zoned ? {} : { local: true }) }, said = line.slice(s.end);
        let g;
        if ((g = /\b(Accepted|Failed) ([\w\/-]{1,40}) for (invalid user )?(.{0,100}?) from (\S{2,60}) port \d{1,5}/.exec(said))) {
          const a = address(g[5]), host = a ? a.host : tidy(g[5], 60), how = g[2] === "publickey" ? "a key" : g[2].startsWith("keyboard") ? "a typed answer" : g[2] === "password" ? "a password" : tidy(g[2], 40);
          if (g[1] === "Accepted") events.push({ ...session(s.t, "SSH session came in", where, n, { detail: `From ${host}, with ${how}`, host }), ...own, who: tidy(g[4], 100) });
          else if (g[2] !== "none") { add(tries, host); events.push({ ...session(s.t, "SSH session turned away", where, n, { detail: `From ${host}, wrong ${g[2] === "publickey" ? "key" : "password"}${g[3] ? " and no such account" : ""}`, host }), ...own, who: tidy(g[4], 100) }); }
        } else if ((g = /\bclose "([^"]{1,1000})" bytes read (\d{1,15}) written (\d{1,15})/.exec(said))) {
          const sent = +g[2], got = +g[3], path = tidy(g[1].replace(/^\/(?=[a-z]:)/i, "").replace(/\//g, "\\"), 1000);
          if (sent || got) events.push({ ...session(s.t, `SSH file transfer ${got ? "to" : "from"} this machine`, where, n, { path, detail: `${count(got || sent)} bytes, by SFTP` }), ...own });
        }
      }
      list(out, "Addresses that failed to sign in by SSH", where, source(where), counted(tries, "Wrong password, key or name"));
      out.notes.push(events.length ? LOCAL : "The log has no sign-in that Trawl can read.");
      return log(out, events);
    }

    // ---- settings of remote access tools: where they lead
    function servers(out, title, where, rows, note) {
      list(out, title, where, source(where), [...new Set(rows.filter(Boolean))].map((text) => ({ text, note })));
      out.records = rows.length;
      out.notes.push(rows.length ? "Passwords and keys in this file are never shown." : "The file names no server.");
      return out;
    }
    const pairs = (text) => { const all = []; for (const [raw] of lines(text)) { const line = raw.trim(), m = /^["']?([\w.-][\w .-]{0,79}?)["']?\s{0,20}[=:]\s{0,20}(.*)$/.exec(line); if (m && !/^[#;\[]/.test(line)) all.push([m[1].toLowerCase(), m[2].replace(/^(["'])(.*)\1$/, "$2")]); } return all; };
    function picked(what, title, note, names) {
      return (text, where) => servers({ what, records: 0, notes: [] }, title, where, pairs(text).filter(([k, v]) => names[k] && v).map(([k, v]) => `${names[k]}: ${/:\/\//.test(v) ? safeUrl(v) : /name|port|type|group|protocol/i.test(names[k]) ? safe(v, 200) : hostOnly(v)}`), note);
    }
    const LEADS = "The server that controls this tool";
    const mesh = picked("MeshAgent settings", "MeshAgent server", LEADS, { meshserver: "server", meshname: "group name" });
    const netsupport = picked("NetSupport settings", "NetSupport gateway", LEADS, { gatewayaddress: "gateway", secondarygateway: "second gateway", port: "port", secondaryport: "second port" });
    const rustdeskSettings = picked("RustDesk settings", "RustDesk servers", LEADS, { rendezvous_server: "server in use", "custom-rendezvous-server": "server that was set", "relay-server": "relay server", "api-server": "account server" });
    const ngrokSettings = picked("ngrok settings", "ngrok tunnels in its settings", "What the tunnel leads to", { addr: "leads to", "- addr": "leads to", hostname: "public address", domain: "public address", url: "public address", remote_addr: "public address", proto: "protocol" });
    const cloudflaredSettings = picked("Cloudflare Tunnel settings", "Cloudflare tunnels in its settings", "What the tunnel leads to", { hostname: "public address", "- hostname": "public address", service: "leads to", "- service": "leads to", tunnel: "tunnel name" });
    function simplehelp(text, where) {
      const rows = [], out = { what: "SimpleHelp settings", records: 0, notes: [] };
      for (const m of text.matchAll(/<ConnectTo\b[^<]{0,2000}?(?:>[^<]{0,1000}|\/>)/gi)) for (const u of m[0].matchAll(/(?<![a-z0-9:.-])(?:[a-z][a-z0-9+.-]{1,15}:\/\/)?[a-z0-9][a-z0-9.-]{0,200}\.[a-z0-9-]{1,60}(?::\d{1,5})?(?=[\/"'<,;\s])/gi)) rows.push(safeUrl(u[0]));
      return servers(out, "SimpleHelp servers", where, rows, LEADS);
    }
    // ScreenConnect's client keeps the relay it calls and the address it last found for it. The k= part is a key.
    function screenconnect(text, where) {
      const rows = [], out = { what: "ScreenConnect client settings", records: 0, notes: [] }, plain = text.replace(/&amp;/g, "&");
      for (const m of plain.matchAll(/[?&]h=([^&"'<\s]{1,253})(?:&p=(\d{1,5}))?/g)) rows.push(`calls ${hostOnly(m[1])}${m[2] ? ", port " + m[2] : ""}`);
      const map = /HostToAddressMap[^<]{0,200}(?:>\s{0,200}<value[^<>]{0,100}>|value\s{0,5}=\s{0,5}["'])([^<"']{1,4000})/i.exec(plain);
      if (map) for (const part of map[1].split(/[;,|\r\n]+/)) {
        const m = /^\s{0,20}([a-z0-9][a-z0-9.-]{0,250}?)\s{0,3}[-=:>]{1,2}\s{0,3}((?:\d{1,3}\.){3}\d{1,3})(?:\D{1,3}(\d{13}))?/i.exec(part);
        if (m) rows.push(`${hostOnly(m[1])} was at ${m[2]}${m[3] ? `, last found on ${clock(Math.floor(m[3] / 1000))} UTC` : ""}`);
      }
      servers(out, "ScreenConnect server", where, rows, LEADS);
      if (rows.length) out.notes.push("Ask whether the server it calls is one of yours. Attackers install ScreenConnect pointed at a server of their own.");
      return out;
    }

    // ---- Windows' own text records
    // Windows 11 keeps a list of the programs people started from the desktop, for its compatibility help.
    function pcaLaunch(text, where) {
      const out = { what: "Windows list of programs started from the desktop", records: 0, notes: [] }, programs = [];
      let odd = 0;
      for (const [line] of lines(text)) {
        if (!line.trim()) continue;
        const bar = line.lastIndexOf("|"), s = bar > 0 ? stamp(line.slice(bar + 1).trim()) : null;
        if (!s || !s.t) { odd++; continue; }
        out.records++;
        programs.push({ path: tidy(line.slice(0, bar), 1000), by: "pca", who: where.user, last: s.t, facts: [], from: where.name });
      }
      return pcaDone(out, programs, odd);
    }
    function pcaDone(out, programs, odd) {
      if (!programs.length && odd) return null;
      for (const p of programs) { if (p.last) { out.from = Math.min(out.from || p.last, p.last); out.to = Math.max(out.to || 0, p.last); } }
      if (programs.length) { out.programs = programs; out.notes.push("Windows 11 writes this list for programs started from the desktop, the Start menu or File Explorer. A program started from a command line or by another program is not in it. The times are UTC."); }
      if (odd) out.notes.push(`${count(odd)} ${odd === 1 ? "line was" : "lines were"} not in the usual layout and could not be read.`);
      return out;
    }
    const PCA = { 0: "Its installer did not finish", 1: "Its driver was blocked", 2: "It ended in an unusual way", 3: "Windows' compatibility help looked at it" };
    function pcaGeneral(text, where) {
      const out = { what: "Windows compatibility records of programs", records: 0, notes: [] }, all = new Map();
      let odd = 0;
      for (const [line] of lines(text)) {
        if (!line.trim()) continue;
        const f = line.split("|"), s = stamp(f[0].trim());
        if (!s || !s.t || f.length < 3 || !f[2].trim()) { odd++; continue; }
        out.records++;
        const path = tidy(f[2], 1000), key = path.toLowerCase(), sort = f[1].trim();
        let p = all.get(key);
        if (!p) { p = { path, by: "pca", who: where.user, facts: [], from: where.name, seen: new Set() }; all.set(key, p); for (const [i, label] of [[3, "Product"], [4, "Company"], [5, "Version"]]) if (f[i] && f[i].trim()) p.facts.push({ label, value: tidy(f[i], 200) }); }
        // A driver that was blocked did not run.
        if (sort !== "1" && s.t > (p.last || 0)) p.last = s.t;
        const said = (PCA[sort] || "Windows noted it") + (f[7] && f[7].trim() ? ": " + tidy(f[7], 120) : "");
        if (p.seen.size < 3 && !p.seen.has(said)) { p.seen.add(said); p.facts.push({ label: "What Windows noted", value: `${said} (${clock(s.t)} UTC)` }); }
      }
      return pcaDone(out, [...all.values()].map(({ seen, ...p }) => p), odd);
    }

    // Defender's own log. It is large; what is kept is what it found, what it was told to skip, and the programs it timed.
    function mplog(text, where) {
      const out = { what: "Microsoft Defender log", records: 0, notes: [] }, events = [], programs = new Map(), fresh = once(3600), skipped = new Set();
      const WORDS = /DETECTION|\[Exclusion\]|EMS detection|Blocked file|ProcessImageName/;
      let t = 0;
      for (const [line, n] of lines(text)) {
        out.records++;
        const c = line.charCodeAt(0);
        if (c >= 48 && c <= 57) { const s = stamp(line); if (s && s.t) t = s.t; }
        if (!t || !WORDS.test(line)) continue;
        const from = `${where.name}, line ${n}`;
        let g;
        if ((g = /ProcessImageName: ([^,]{1,300}),/.exec(line))) {
          const get = (k) => { const m = new RegExp(k + ": ([^,]{1,600})").exec(line); return m ? m[1].trim() : ""; }, name = tidy(g[1], 300), key = name.toLowerCase(), files = +get("Count") || 0;
          let p = programs.get(key);
          if (!p) { if (programs.size >= 20000) continue; p = { path: name, by: "mplog", first: t, last: 0, files: 0, slow: 0, file: "" }; programs.set(key, p); }
          if (t > p.last) p.last = t;
          if (t < p.first) p.first = t;
          p.files += files;
          const slow = +get("MaxTime") || 0, file = get("MaxTimeFile");
          if (file && slow >= p.slow) { p.slow = slow; p.file = tidy(file.replace(/->.*$/, ""), 200); }
        } else if ((g = /DETECTION(?:_ADD(?:#\d+)?|EVENT(?: MPSOURCE_\w{1,40})?) ([A-Za-z]{2,40}:[\w.\/!-]{2,150}) ?(.*)$/.exec(line)) || (g = /EMS detection: ([A-Za-z]{2,40}:[\w.\/!-]{2,150})(.*)$/.exec(line))) {
          const file = /(?:^|[;,\s])(?:file|containerfile):(?:_)?([^;]{1,1000})/.exec(g[2]), path = file ? tidy(file[1].replace(/->.*$/, ""), 1000) : "";
          if (fresh(t, g[1] + path)) events.push({ t, kind: "defender-found", what: "Defender found a threat", who: "", ...(path ? { path } : {}), detail: g[1] + (/EMS/.test(line) ? ", in memory" : ""), from });
        } else if ((g = /Blocked file: ?(.{1,1000}?)(?:\.? Process: ?(.{1,300}))?$/.exec(line))) {
          if (fresh(t, g[1])) events.push({ t, kind: "defender-found", what: "Defender blocked a file", who: "", path: tidy(g[1], 1000), detail: "Defender stopped a program from opening this file" + (g[2] ? ": " + tidy(g[2], 200) : ""), from });
        } else if ((g = /\[Exclusion\] ?(.{1,1000}?)(?: -> (.{1,1000}))?$/.exec(line))) {
          const path = tidy(g[2] || g[1], 300);
          if (!skipped.has(path.toLowerCase()) && skipped.size < 5000) { skipped.add(path.toLowerCase()); events.push({ t, kind: "defender-exclusion", what: "Defender was told to skip something", who: "", detail: path, from }); }
        }
      }
      if (programs.size) out.programs = [...programs.values()].map((p) => ({ path: p.path, by: "mplog", first: p.first, last: p.last, facts: [...(p.files ? [{ label: "Files Defender checked for it", value: count(p.files) }] : []), ...(p.file ? [{ label: "File that took longest to check", value: p.file }] : [])], from: where.name }));
      out.notes.push("Defender writes these times in UTC. It times how much it slows each program down, so a program in this list was running at that time, even if it has since been deleted.");
      if (skipped.size) out.notes.push("The time beside something Defender was told to skip is when this log first names it, not when it was set.");
      return log(out, events);
    }

    // The Windows firewall's log. It can have a million lines, so it is counted and not listed.
    function firewall(text, where) {
      const out = { what: "Windows firewall log", records: 0, notes: [] }, refused = new Map(), reached = new Map(), came = new Map(), acts = new Map();
      let f = ["date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port"], utc = false, from = 0, to = 0;
      const at = {}, set = () => { for (const k of ["date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port", "path"]) at[k] = f.indexOf(k); };
      set();
      for (const [line] of lines(text)) {
        if (line[0] === "#") {
          if (line.startsWith("#Fields:")) { f = line.slice(8).trim().toLowerCase().split(/\s+/); set(); }
          else if (/^#Time Format:/i.test(line)) utc = /utc|gmt/i.test(line);
          continue;
        }
        const p = line.split(" "), act = p[at.action], a = p[at["src-ip"]], b = p[at["dst-ip"]];
        if (p.length < 6 || !/^\d{4}-\d\d-\d\d$/.test(p[at.date] || "") || !act || !a || !b) continue;
        out.records++;
        const s = stamp(p[at.date] + " " + p[at.time]);
        if (s && s.t) { if (!from || s.t < from) from = s.t; if (s.t > to) to = s.t; }
        const way = (at.path >= 0 && p[at.path]) || "", port = p[at["dst-port"]], proto = p[at.protocol];
        add(acts, act);
        const inward = way === "RECEIVE" || (way !== "SEND" && inside(b) && !inside(a));
        if (/^DROP/i.test(act)) add(refused, inward ? `${a} to port ${port} (${proto})` : `${a} to ${b}, port ${port} (${proto})`);
        else if (/^ALLOW/i.test(act)) { if (inward) add(came, `${a} to port ${port} (${proto})`); else if (!inside(b)) add(reached, `${b}, port ${port} (${proto})`); }
      }
      if (from) { out.from = from; out.to = to; }
      const top = (map, note) => counted(map, note).slice(0, 50);
      list(out, "Allowed in by the firewall", where, source(where), top(came, "Allowed in"));
      list(out, "Refused by the firewall", where, source(where), top(refused, "Refused"));
      list(out, "Internet addresses this machine reached", where, source(where), top(reached, "Allowed out"));
      if (!out.records) out.notes.push("The firewall log is empty. Windows only fills it when it is told to.");
      else out.notes.push(`${[...acts].map(([k, n]) => `${count(n)} ${k.toLowerCase()}`).slice(0, 8).join(", ")}. Each list has the 50 seen most often. The rest are in the file.`, utc ? "These times are UTC." : LOCAL, "Windows only keeps the newest part: the file starts again when it is full.");
      return out;
    }

    // Windows Error Reporting: one file for each time a program crashed or stopped answering.
    function crash(text, where) {
      const v = new Map(), out = { what: "Windows report of a program that crashed", records: 0, notes: [] };
      for (const [line] of lines(text)) { const eq = line.indexOf("="); if (eq > 0) { v.set(line.slice(0, eq).trim().toLowerCase(), line.slice(eq + 1).trim()); out.records++; } }
      const sort = v.get("eventtype") || "", ticks = Number(v.get("eventtime") || 0), t = ticks > 1.2e17 && ticks < 2e17 ? Math.floor(ticks / 1e7 - 11644473600) : 0;
      if (!sort && !ticks) return null;
      const path = tidy(v.get("apppath") || v.get("nsappname") || v.get("originalfilename") || "", 1000), sig = (rx) => { for (let i = 0; i < 12; i++) if (rx.test(v.get(`sig[${i}].name`) || "")) return tidy(v.get(`sig[${i}].value`) || "", 120); return ""; };
      const hung = /hang/i.test(sort), fell = /crash|^bex|clr20|mof|exception/i.test(sort), module = sig(/^(?:fault module name|fehlermodulname)$/i), code = sig(/^exception code$/i);
      const kind = tidy(v.get("friendlyeventname") || "", 100);
      if (t) log(out, [{ t, kind: "crash", what: hung ? "Program stopped answering" : fell ? "Program crashed" : "Windows wrote an error report", who: where.user, ...(path ? { path } : {}), detail: [kind || sort, module && "in " + module, code && "code " + code].filter(Boolean).join(", "), from: where.name + (where.folder ? ", in " + where.folder.split("\\").pop() : "") }]);
      else out.notes.push("The report does not give a time that can be read.");
      if (t) out.notes.push("The time is UTC. A report shows that the program ran, and where it was.");
      return out;
    }

    // What PowerShell writes when it is told to keep a copy of everything typed and shown.
    function transcript(text, where) {
      const out = { what: "PowerShell transcript", records: 0, notes: [] }, events = [];
      if (!/PowerShell transcript start/i.test(text.slice(0, 2000))) { if (!/^\*{10,}/m.test(text.slice(0, 2000))) return null; }
      let who = where.user, t = 0, exact = false, now = null;
      const packed = (s) => { const m = /(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)/.exec(s); return m ? time(m[1], m[2], m[3], m[4], m[5], m[6]) : 0; };
      const shut = () => { if (now) { events.push({ ...now, command: hide(cut(now.command, 4000)) }); now = null; } };
      for (const [line, n] of lines(text)) {
        const g = /^(Start time|End time|Command start time|Username|RunAs User|Host Application): {0,3}(.*)$/.exec(line);
        if (g) {
          if (g[1] === "Start time" || g[1] === "Command start time") { shut(); const at = packed(g[2]); if (at) { t = at; exact = g[1] !== "Start time"; } }
          else if (g[1] === "Username" && !who) who = tidy(g[2], 120);
          else if (g[1] === "Host Application" && t) { out.records++; events.push({ t, kind: "powershell", what: "PowerShell was started", who, command: hide(cut(g[2], 4000)), detail: "The start of a transcript", from: `${where.name}, line ${n}`, local: true }); }
          else if (g[1] === "End time") shut();
          continue;
        }
        const typed = /^(?:\[[^\]]{1,100}\]: )?PS(?: [^>]{0,300})?> ?(.+)$/.exec(line);
        if (typed) {
          shut();
          if (!t) continue;
          out.records++;
          now = { t, kind: "powershell", what: "PowerShell command in a transcript", who, command: typed[1], detail: exact ? "" : "The time is when the transcript started: this kind does not time each command", from: `${where.name}, line ${n}`, local: true };
        } else if (now && /^>> /.test(line)) now.command += "\n" + line.slice(3);
        else if (now) shut();
      }
      shut();
      if (events.length) out.notes.push(LOCAL, "The file also has what each command answered. Open it to read that.");
      return log(out, events);
    }

    // ---- which file it is
    // The path it had on the machine, in small letters; what to call it; what reads it; and whether it can be large.
    // A name that other programs use too is only known in its own folder.
    const ROUTES = [
      [/(?:^|\\)connection_trace\.txt$/, "AnyDesk list of sessions", anydeskSessions],
      [/(?:^|\\)ad(?:_svc)?\.trace$/, "AnyDesk log", anydeskTrace, true],
      [/(?:^|\\)connections_incoming\.txt$/, "TeamViewer list of sessions that came in", (t, w) => teamviewer(t, w, true)],
      [/(?:^|\\)connections\.txt$/, "TeamViewer list of sessions that went out", (t, w) => teamviewer(t, w, false)],
      [/(?:^|\\)teamviewer[^\\]*_logfile[^\\]*\.log$/, "TeamViewer log", teamviewerLog, true],
      [/(?:^|\\)splog[^\\]*\.(?:txt|log)$/, "Splashtop log", splashtop, true],
      [/(?:^|\\)ftclog[^\\]*\.(?:txt|log)$/, "Splashtop list of files sent", splashtopFiles, true],
      [/(?:^|\\)splashtop\\(?:.*\\)?[^\\]+\.(?:txt|log)$/, "Splashtop log", known("Splashtop log"), true],
      [/(?:^|\\)supremo(?:service)?\.[^\\]*\.log$|(?:^|\\)supremoremotedesktop\\(?:.*\\)?[^\\]+\.log$/, "Supremo log", supremo, true],
      [/(?:^|\\)connection_in_log\.txt$|(?:^|\\)ultraviewer\\(?:.*\\)?connectionlog\.log$/, "UltraViewer list of connections", ultraviewer, true],
      [/(?:^|\\)ultraviewer\\(?:.*\\)?[^\\]+\.(?:txt|log)$|(?:^|\\)ultraviewerservice_log\.txt$/, "UltraViewer log", known("UltraViewer log", "A chat log here has what was typed during a session."), true],
      [/(?:^|\\)(?:rut|rms)_log_[^\\]*\.html?$/, "Remote Utilities log", remoteUtilities, true],
      [/(?:^|\\)remote utilities[^\\]*\\(?:.*\\)?install\.log$/, "Remote Utilities installation log", known("Remote Utilities installation log")],
      [/(?:^|\\)ammyy\\(?:.*\\)?[^\\]+\.log$/, "Ammyy Admin log", ammyy, true],
      [/(?:^|\\)rustdesk\\(?:.*\\)?log\\(?:.*\\)?[^\\]+\.log$|(?:^|\\)rustdesk[^\\]*\.log$/, "RustDesk log", rustdesk, true],
      [/(?:^|\\)rustdesk[^\\]*\.toml$/, "RustDesk settings", rustdeskSettings],
      [/(?:^|\\)ateraagent\\(?:.*\\)?log\.txt$/, "Atera log", atera, true],
      [/(?:^|\\)jwappssharedconfig\\(?:.*\\)?serviceconfig\.xml$/, "SimpleHelp settings", simplehelp],
      [/(?:^|\\)(?:simplehelp|jwrapper-remote access)\\(?:.*\\)?[^\\]+\.(?:log|txt)$/, "SimpleHelp log", known("SimpleHelp log"), true],
      [/(?:^|\\)mesh(?:agent|central)[^\\]*\.msh$/, "MeshAgent settings", mesh],
      [/(?:^|\\)mesh ?agent\\(?:.*\\)?[^\\]+\.log$|(?:^|\\)meshagent[^\\]*\.log$/, "MeshAgent log", known("MeshAgent log"), true],
      [/(?:^|\\)tacticalagent\\(?:.*\\)?[^\\]+\.log$/, "Tactical RMM log", known("Tactical RMM log"), true],
      [/(?:^|\\)client32u?\.ini$/, "NetSupport settings", netsupport],
      [/(?:^|\\)netsupport\\(?:.*\\)?[^\\]+\.log$/, "NetSupport log", known("NetSupport log"), true],
      [/(?:^|\\)screenconnect client[^\\]*\\(?:.*\\)?(?:user|system|app)\.config$/, "ScreenConnect client settings", screenconnect],
      [/(?:^|\\)logmein\\(?:.*\\)?[^\\]+\.log$/, "LogMeIn log", logmein, true],
      [/(?:^|\\)(?:logmeinlogs|gotoassist[^\\]*|gotoresolve[^\\]*|gotomypc[^\\]*|goto opener)\\(?:.*\\)?[^\\]+\.(?:log|txt)$/, "GoTo log", known("GoTo log"), true],
      [/(?:^|\\)action1_log_[^\\]*\.log$/, "Action1 log", action1, true],
      [/(?:^|\\)level\\(?:.*\\)?[^\\]+\.log$/, "Level log", level, true],
      [/(?:^|\\)chrome remote desktop\\(?:.*\\)?[^\\]+\.json$/, "Chrome Remote Desktop settings", known("Chrome Remote Desktop settings", "Chrome Remote Desktop writes its sessions to the Application event log and keeps no log file. This file has the account the machine is shared with, and its keys are hidden when it is opened.")],
      [/(?:^|\\)tvnserver[^\\]*\.log$|(?:^|\\)tightvnc\\(?:.*\\)?[^\\]+\.log$/, "TightVNC server log", tightvnc, true],
      [/(?:^|\\)mslogon\.log$/, "UltraVNC list of connections", ultravnc, true],
      [/(?:^|\\)vncserver[^\\]*\.log(?:\.[^\\]+)?$/, "RealVNC server log", realvnc, true],
      [/(?:^|\\)(?:winvnc|vncviewer)[^\\]*\.log(?:\.[^\\]+)?$|(?:^|\\)(?:uvnc bvba|ultravnc|realvnc[^\\]*)\\(?:.*\\)?[^\\]+\.log(?:\.[^\\]+)?$/, "VNC log", known("VNC log"), true],
      [/(?:^|\\)radm_log[^\\]*\.html?$/, "Radmin log", known("Radmin log"), true],
      [/(?:^|\\)ngrok[^\\]*\.log$/, "ngrok log", ngrok, true],
      [/(?:^|\\)ngrok\.ya?ml$/, "ngrok settings", ngrokSettings],
      [/(?:^|\\)cloudflared[^\\]*\.log$|(?:^|\\)\.?cloudflared\\(?:.*\\)?[^\\]+\.log$/, "Cloudflare Tunnel log", cloudflared, true],
      [/(?:^|\\)\.?cloudflared\\(?:.*\\)?config\.ya?ml$/, "Cloudflare Tunnel settings", cloudflaredSettings],
      [/(?:^|\\)tailscale-[^\\]*\.txt$|(?:^|\\)tailscale\\(?:.*\\)?[^\\]+\.(?:txt|log)$/, "Tailscale log", tailscale, true],
      [/(?:^|\\)sshd[^\\]*\.log$/, "OpenSSH server log", sshd, true],
      [/(?:^|\\)\.?rclone\.conf$/, "rclone settings", rclone],
      [/(?:^|\\)setupapi\.dev(?:\.[\w-]+)?\.log$/, "Windows log of devices being set up", setup, true],
      [/(?:^|\\)drivers\\etc\\hosts$/, "Windows hosts file", hosts],
      [/\.rdp$/, "Saved Remote Desktop connection", rdp],
      [/(?:^|\\)\.ssh\\known_hosts$/, "OpenSSH list of servers", knownHosts],
      [/(?:^|\\)\.ssh\\authorized_keys$|(?:^|\\)programdata\\ssh\\administrators_authorized_keys$/, "OpenSSH list of keys allowed to sign in", authorized],
      [/(?:^|\\)recentservers\.xml$/, "FileZilla recent servers", filezilla],
      [/(?:^|\\)sitemanager\.xml$/, "FileZilla saved sites", filezilla],
      [/(?:^|\\)winscp\.ini$/, "WinSCP settings", winscp],
      [/(?:^|\\)pcaapplaunchdic\.txt$/, "Programs started from the desktop", pcaLaunch, true],
      [/(?:^|\\)pcageneraldb\d*\.txt$/, "Windows compatibility records of programs", pcaGeneral, true],
      [/(?:^|\\)mplog-[^\\]*\.log$/, "Microsoft Defender log", mplog, true],
      [/(?:^|\\)pfirewall[^\\]*\.log(?:\.[^\\]+)?$/, "Windows firewall log", firewall, true],
      [/(?:^|\\)report\.wer$/, "Windows report of a program that crashed", crash],
      [/(?:^|\\)powershell_transcript[^\\]*\.txt$/, "PowerShell transcript", transcript, true],
    ];
    const seconds = (x) => (typeof x === "number" && x > 0 ? Math.floor(x) : 0);
    function placed(given) {
      const g = given || {}, where = { name: String(g.name || ""), folder: String(g.folder || "").replace(/\//g, "\\").replace(/\\+$/, ""), user: String(g.user || ""), modified: seconds(g.modified) };
      const at = ((where.folder ? where.folder + "\\" : "") + where.name).toLowerCase(), route = ROUTES.find(([rx]) => rx.test(at));
      return { where, route };
    }
    function read(bytes, given) {
      const { where, route } = placed(given);
      if (!route || !bytes || !bytes.length) return null;
      // A log's newest lines are at its end, a settings file's first ones at its start.
      const [, , run, big] = route, most = big ? MOST.large : MOST.small, over = bytes.length > most;
      let text = decoded(!over ? bytes : big ? bytes.subarray((bytes.length - most) & ~1) : bytes.subarray(0, most));
      if (text) text = noZeros(text);
      if (text === null) return null;
      const out = run(text, where);
      if (!out) return null;
      if (over) out.notes.push(big ? `The file is too large to read whole: only its last ${most / 1024 ** 2} MB were read, and line numbers count from there.` : `The file is far larger than it should be: only its first ${most / 1024 ** 2} MB were read.`);
      if (!out.notes.length) delete out.notes;
      return out;
    }

    // ---- opening one file
    // Trawl's own collector writes these. What each is, which columns come first, and the order to start in.
    // A column's codes are put into words where Windows only gives a number.
    const RECORD = { 1: "A (an IPv4 address)", 2: "NS (a name server)", 5: "CNAME (another name for it)", 6: "SOA", 12: "PTR (the name for an address)", 15: "MX (a mail server)", 16: "TXT", 28: "AAAA (an IPv6 address)", 33: "SRV (a service)", 65: "HTTPS" };
    const LIVE = {
      system: { title: "The machine", note: "Which Windows this is, when it last started and which time zone its clock is in." },
      processes: { title: "Running programs", note: "Every program that was running when the collector ran, what started it and the full command.", first: ["Name", "Owner", "StartTime", "CommandLine", "ProcessId", "ParentProcessId", "ExecutablePath", "SessionId"], sort: "StartTime" },
      tcp_connections: { title: "Network connections", note: "Which addresses the machine was talking to when the collector ran, and which program was doing it. \"Listen\" is a program waiting for others to connect.", first: ["ProcessName", "RemoteAddress", "RemotePort", "State", "LocalPort", "LocalAddress", "CreationTime", "OwningProcess"], sort: "CreationTime" },
      udp_listeners: { title: "Programs listening on UDP", note: "Programs waiting for UDP traffic when the collector ran.", first: ["ProcessName", "LocalPort", "LocalAddress", "CreationTime", "OwningProcess"] },
      services: { title: "Services", note: "Programs Windows runs in the background, and whether each starts by itself. An unusual folder in the path is worth a look.", first: ["DisplayName", "State", "StartMode", "PathName", "StartName", "Name", "ProcessId", "Description"] },
      scheduled_tasks: { title: "Scheduled tasks", note: "What Windows was told to run by itself, and when each last ran.", first: ["TaskName", "Actions", "LastRunTime", "RunAs", "State", "Registered", "Author", "TaskPath"], sort: "Registered", codes: { LastTaskResult: { 0: "Worked", 267009: "Running now", 267011: "Has not run yet", 267014: "Stopped by someone", 2147942402: "Its file was not found" } } },
      autoruns: { title: "Programs that start by themselves", note: "What starts when Windows does or when someone signs in: the Run keys, the Startup folders and a few places attackers use.", first: ["Name", "Command", "User", "Type", "Location", "Modified"] },
      local_users: { title: "Accounts on this machine", note: "The accounts the machine itself keeps. A new one, or one whose password was set lately, is worth asking about.", first: ["Name", "Disabled", "LastLogon", "PasswordLastSet", "Description", "FullName", "SID"], sort: "PasswordLastSet" },
      local_group_members: { title: "Members of the machine's groups", note: "Who is an administrator here, and who may use Remote Desktop.", first: ["Group", "Member", "Class", "MemberSID"] },
      smb_shares: { title: "Shared folders", note: "Folders this machine offers to others. A name that ends in $ is hidden, and Windows makes some of those itself.", first: ["Name", "Path", "Description", "Type"] },
      smb_sessions: { title: "Machines using the shared folders", note: "Which computers and accounts had a shared folder open when the collector ran.", first: ["ClientComputerName", "ClientUserName", "NumOpens", "SecondsExists", "SecondsIdle"] },
      smb_open_files: { title: "Shared files that were open", note: "Files other computers had open when the collector ran.", first: ["Path", "ClientComputerName", "ClientUserName"] },
      defender_status: { title: "Microsoft Defender's state", note: "Whether virus protection was on when the collector ran, and how old its definitions were." },
      defender_detections: { title: "What Microsoft Defender found", note: "Each time Defender found something, what it was and what was done about it.", first: ["InitialDetectionTime", "ThreatName", "Resources", "ThreatStatusID", "ProcessName", "DomainUser", "ActionSuccess"], sort: "InitialDetectionTime",
        codes: { ThreatStatusID: { 0: "Not known", 1: "Found", 2: "Cleaned", 3: "Quarantined", 4: "Removed", 5: "Allowed", 6: "Blocked", 102: "Could not be quarantined", 103: "Could not be removed", 104: "Could not be allowed", 105: "Left alone", 107: "Could not be blocked" }, DetectionSourceTypeID: { 0: "Not known", 1: "Someone's scan", 2: "The system", 3: "Real-time protection", 4: "A download or attachment", 5: "Network inspection", 7: "Early start-up check" } } },
      defender_exclusions: { title: "What Microsoft Defender was told to skip", note: "Defender does not look at any of these. Attackers add their own folder here.", first: ["Type", "Value", "Name"] },
      shadow_copies: { title: "Shadow copies", note: "Older copies of the drive that Windows keeps. Ransomware deletes them, so none at all is worth asking about.", first: ["InstallDate", "VolumeName", "DeviceObject", "OriginatingMachine", "ID"], sort: "InstallDate" },
      installed_software: { title: "Installed programs", note: "Programs that added themselves to the list of installed software. Look for remote access and copying tools.", first: ["DisplayName", "Publisher", "InstallDate", "DisplayVersion", "InstallLocation", "Scope", "UninstallString"], sort: "InstallDate" },
      dns_cache: { title: "Names looked up lately", note: "Names this machine had looked up and not yet forgotten. It empties when the machine restarts.", first: ["Entry", "Data", "Type", "TimeToLive", "Status", "Name"], codes: { Type: RECORD, Status: { 0: "Found", 9003: "No such name", 9701: "No record of that type" }, Section: { 1: "Answer", 2: "Authority", 3: "Additional" } } },
      firewall_rules: { title: "Firewall rules", note: "What the Windows firewall lets in and out. Rules added for a program in an unusual folder are worth a look.", first: ["DisplayName", "Direction", "Action", "Program", "LocalPort", "RemoteAddress", "Protocol", "Profile"] },
      network_adapters: { title: "Network adapters", note: "The machine's own addresses, and the servers it uses to look up names.", first: ["Description", "IPAddress", "MACAddress", "DNSServers", "DefaultIPGateway", "DHCPServer"] },
      mapped_drives: { title: "Mapped network drives", note: "Folders on other machines that an account has given a drive letter.", first: ["User", "Drive", "RemotePath", "ConnectAs"] },
      usb_storage: { title: "USB drives", note: "USB drives that have been plugged in to this machine at some time.", first: ["FriendlyName", "Serial", "Manufacturer", "Device"] },
      rdp_settings: { title: "Remote Desktop settings", note: "Whether Remote Desktop is on, and on which port.", first: ["Name", "Value", "Key"] },
      files: { title: "Files on the machine", note: "The collector's list of files, with their sizes and times.", first: ["Path", "Size", "Modified", "Created", "Accessed"] },
    };
    // Tables with no line of names at their top.
    const BARE = [
      [/(?:^|\\)pcaapplaunchdic\.txt$/, "|", ["Program", "Last started"], "Windows 11 writes this list for programs started from the desktop, the Start menu or File Explorer. The times are UTC.", { sort: "Last started" }],
      [/(?:^|\\)pcageneraldb\d*\.txt$/, "|", ["When", "What was noted", "Program", "Product", "Company", "Version", "Program ID", "Message"], "Windows' compatibility help wrote these. The times are UTC.", { sort: "When", codes: { "What was noted": PCA } }],
    ];
    const LOOK = { rows: 10000000, columns: 300, text: 5000000, whole: 8 * 1024 ** 2, kept: 50000, line: 20000, choices: 60, facets: 8, shown: 9 };
    const label = (s) => { const w = String(s).replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z])([A-Z][a-z])/g, "$1 $2").replace(/_+/g, " ").replace(/\s+/g, " ").trim().split(" ").filter(Boolean).map((x, i) => (/^[A-Z0-9]{2,}s?$/.test(x) ? x : /^(?:id|ip|dns|url|utc|sid|mac|usb|tcp|udp)$/i.test(x) ? x.toUpperCase() : i ? x.toLowerCase() : x[0].toUpperCase() + x.slice(1))).join(" "); return cut(w || "(no name)", 60); };
    // Text in a file order that puts 9 before 10.
    const natural = (s) => s.slice(0, 200).toLowerCase().replace(/\d+/g, (d) => (d.length < 12 ? d.padStart(12, "0") : d));

    // The bytes of a file as text that is decoded a piece at a time: units of one byte, or of two in UTF-16.
    function paper(b) {
      const all = b;
      b = noTail(b);
      if (!b.length) return null;
      let from = 0, sort = "";
      if (b[0] === 0xff && b[1] === 0xfe) { sort = "le"; from = 2; }
      else if (b[0] === 0xfe && b[1] === 0xff) { sort = "be"; from = 2; }
      else {
        const n = Math.min(b.length, 4096) & ~1;
        let even = 0, odd = 0;
        for (let i = 0; i < n; i += 2) { if (!b[i]) even++; if (!b[i + 1]) odd++; }
        if (n >= 4 && odd > n / 2 * 0.8 && even < n / 2 * 0.1) sort = "le";
        else if (n >= 4 && even > n / 2 * 0.8 && odd < n / 2 * 0.1) sort = "be";
        else if (even + odd) return null;
      }
      if (sort) {
        b = all.subarray(0, Math.min(all.length, b.length + (b.length & 1))); // the last letter's own zero
        const n = (b.length - from) >> 1, u = new Uint16Array(n);
        if (sort === "le") for (let i = 0, p = from; i < n; i++, p += 2) u[i] = b[p] | b[p + 1] << 8;
        else for (let i = 0, p = from; i < n; i++, p += 2) u[i] = b[p] << 8 | b[p + 1];
        const d = new TextDecoder("utf-16le", { ignoreBOM: true });
        b = u;
        if (!plain(u)) return null;
        return { u, wide: true, text: (x, y) => noZeros(d.decode(u.subarray(x, y))) };
      }
      if (!plain(b)) return null;
      if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) b = b.subarray(3);
      const u = b, d = new TextDecoder(isUtf8(u) ? "utf-8" : "windows-1252", { ignoreBOM: true });
      return { u, wide: false, text: (x, y) => noZeros(d.decode(u.subarray(x, y))) };
    }
    // Text has almost no control characters. Pictures, programs and packed files are full of them.
    function plain(u) {
      const n = Math.min(u.length, 65536);
      let odd = 0;
      for (let i = 0; i < n; i++) { const c = u[i]; if (c < 32 && c !== 9 && c !== 10 && c !== 13 && c !== 12 && c !== 27) odd++; }
      return odd * 50 <= n;
    }

    // Where each line starts. ``at`` has one more than there are lines, for the end.
    function starts(u) {
      let at = new Uint32Array(Math.min(LOOK.rows + 2, Math.max(1024, u.length >> 5))), n = 0, p = 0;
      while (p < u.length && n < LOOK.rows) {
        if (n + 2 > at.length) { const more = new Uint32Array(Math.min(LOOK.rows + 2, at.length * 2)); more.set(at); at = more; }
        at[n++] = p;
        const i = u.indexOf(10, p);
        p = i < 0 ? u.length : i + 1;
      }
      at[n] = p;
      return { at, n, more: p < u.length };
    }
    // Goes through rows a megabyte at a time, so that decoding is not done once for each. ``use(text, i)``.
    function through(doc, at, n, use) {
      for (let i = 0; i < n;) {
        let end = i + 1;
        while (end < n && at[end + 1] - at[i] < 1048576) end++;
        if (!doc.wide && end > i + 1) {
          // One decode for the piece. Where it is all plain letters, a row's place in the text is its place in the bytes.
          const text = doc.text(at[i], at[end]);
          if (text.length === at[end] - at[i]) { for (let k = i; k < end; k++) use(text.slice(at[k] - at[i], at[k + 1] - at[i]), k); i = end; continue; }
        }
        for (let k = i; k < end; k++) use(doc.text(at[k], at[k + 1]), k);
        i = end;
      }
    }

    const HIDES = "Values that look like passwords or keys are hidden.";
    // What to draw when a table is asked for: search, then filters, then order, then one page. ``t`` has
    // ``n`` rows, ``find(q)`` (which rows have it), ``facets`` (a small number for each row), ``order(id)`` and ``row(i)``.
    function table(t) {
      let last = "", got = null;
      const pick = (ask) => {
        const q = String(ask.q || "").trim().toLowerCase(), want = t.facets.map((f) => { const w = new Set(((ask.filters && ask.filters[f.id]) || []).map(String)); return w.size ? new Set(f.values.map((v, i) => (w.has(v) ? i + 1 : -1)).filter((i) => i > 0)) : null; });
        const has = q ? t.find(q) : null, found = [], counts = t.facets.map(() => new Map());
        for (let i = 0; i < t.n; i++) {
          if (has && !has[i]) continue;
          // A row that fails one filter only is still counted beside that filter's choices, so they say what a click gives.
          let fails = 0, miss = -1;
          for (let k = 0; k < want.length && fails < 2; k++) if (want[k] && !want[k].has(t.facets[k].codes[i])) { fails++; miss = k; }
          if (fails > 1) continue;
          for (let k = 0; k < want.length; k++) if (!fails || k === miss) { const c = t.facets[k].codes[i]; if (c) counts[k].set(c, (counts[k].get(c) || 0) + 1); }
          if (!fails) found.push(i);
        }
        const chosen = t.columns.find((c) => c.id === ask.sort), sort = chosen ? chosen.id : t.sort || "", desc = chosen ? !!ask.desc : !!t.desc;
        let rows = found;
        if (sort && !(sort === t.inOrder && !desc)) {
          const keys = t.order(sort, found), way = desc ? -1 : 1, idx = found.map((_, i) => i);
          // Rows with nothing in this column go last either way.
          idx.sort((a, b) => { const x = keys[a], y = keys[b], no = (x === "" || x === 0 ? 1 : 0) - (y === "" || y === 0 ? 1 : 0); return no || (x < y ? -way : x > y ? way : a - b); });
          rows = idx.map((i) => found[i]);
        }
        return { rows, sort, desc, filters: t.facets.map((f, k) => ({ id: f.id, label: f.label, options: [...counts[k]].sort((a, b) => b[1] - a[1] || a[0] - b[0]).map(([c, n]) => ({ value: f.values[c - 1], label: f.words ? f.words(f.values[c - 1]) : f.values[c - 1], n })) })).filter((f, k) => f.options.length > 1 || want[k]) };
      };
      return { view(ask) {
        ask = ask || {};
        const key = JSON.stringify([ask.q, ask.filters, ask.sort, !!ask.desc]);
        if (key !== last || !got) { got = pick(ask); last = key; }
        const offset = Math.max(0, Math.floor(+ask.offset || 0)), limit = Math.min(2000, Math.max(1, Math.floor(+ask.limit || 200)));
        return { title: t.title, at: "", crumbs: [], branches: [], columns: t.columns, rows: got.rows.slice(offset, offset + limit).map(t.row), total: got.rows.length, ...(got.sort ? { sort: got.sort, desc: got.desc } : {}), filters: got.filters, text: "", notes: t.notes.concat(t.hid && t.hid() ? [HIDES] : []) };
      } };
    }

    // ---- a file of rows and columns
    function fields(s, by) {
      s = s.replace(/\r?\n$/, "");
      if (!s.includes('"')) return s.split(by);
      const out = [];
      for (let at = 0; at <= s.length;) {
        if (s[at] === '"') {
          let end = at;
          for (;;) { end = s.indexOf('"', end + 1); if (end < 0) break; if (s[end + 1] === '"') end++; else break; }
          const next = end < 0 ? -1 : s.indexOf(by, end + 1);
          if (end >= 0) {
            out.push(s.slice(at + 1, end).replace(/""/g, '"') + s.slice(end + 1, next < 0 ? s.length : next));
            if (next < 0) break;
            at = next + 1;
            if (at === s.length) { out.push(""); break; }
            continue;
          }
        }
        const next = s.indexOf(by, at);
        out.push(s.slice(at, next < 0 ? s.length : next));
        if (next < 0) break;
        at = next + 1;
      }
      return out;
    }
    // Where each row starts. A cell in quotes can hold a line end. A quote that never closes is only a character:
    // after a few of those, no cell is let run past its line, or a damaged file would take for ever.
    function records(u, by, from) {
      let at = new Uint32Array(Math.min(LOOK.rows + 2, Math.max(1024, u.length >> 5))), n = 0, p = from, bad = 0, quote = -2; // the next quote, kept so that a file with none is not searched again for each row
      while (p < u.length && n < LOOK.rows) {
        if (n + 2 > at.length) { const more = new Uint32Array(Math.min(LOOK.rows + 2, at.length * 2)); more.set(at); at = more; }
        let end = u.indexOf(10, p);
        if (end < 0) end = u.length;
        if (bad < 5) {
          if (quote !== -1 && quote < p) quote = u.indexOf(34, p);
          for (let i = quote; i >= 0 && i < end; quote = i) {
            if (i !== p && u[i - 1] !== by) { i = u.indexOf(34, i + 1); continue; }
            let shut = i;
            for (;;) { shut = u.indexOf(34, shut + 1); if (shut < 0 || shut - i > 1048576) { shut = -1; break; } if (u[shut + 1] === 34) shut++; else break; }
            if (shut < 0) { bad++; break; }
            if (shut >= end) { end = u.indexOf(10, shut); if (end < 0) end = u.length; }
            i = u.indexOf(34, shut + 1);
          }
        }
        // A line with nothing on it is not a row.
        let k = p;
        while (k < end && u[k] === 13) k++;
        if (k < end) at[n++] = p; else if (!n) from = end + 1;
        p = Math.min(u.length, end + 1);
      }
      at[n] = p;
      return { at, n, more: p < u.length };
    }

    const NUMBER = /^-?(?:0|[1-9]\d{0,14})(?:\.\d{1,9})?$/, CELL_PATH = /^"?(?:[a-z]:\\|\\\\|%\w+%\\|\\SystemRoot\\|\\\?\?\\|\/(?:home|usr|etc|var|opt|root|tmp)\/)/i;
    const whenOf = (v, order) => { const s = v.length < 60 && v.charCodeAt(0) !== 91 ? stamp(v, order) : null; return s && s.t && s.end >= v.trimEnd().length ? s : null; };
    function columnsOf(names, sample, live, order) {
      return names.map((name, i) => {
        const v = sample.map((r) => r[i] || "").filter((x) => x && !/^0001-01-01|^1601-01-01/.test(x)), of = (test) => v.length > 0 && v.filter(test).length >= v.length * 0.9;
        const nice = (live && live.names && live.names[name.toLowerCase()]) || label(name), low = nice.toLowerCase();
        let type = "text";
        if (secretName(name) || (live && live.codes && live.codes[name])) type = "text";
        else if (of((x) => !!whenOf(x, order))) type = "time";
        else if (of((x) => NUMBER.test(x))) type = /\b(?:size|bytes)\b/.test(low) && !/\b[kmg]b\b/.test(low) ? "size" : /\b(?:id|port|process|pid|number|index|code|protocol|type|status|section|build|port|version|year|serial|line|rid|sid|result|date|state|count of)\b/.test(low) || /pid$|port$|id$/i.test(name) ? "text" : "number";
        else if (/\b(?:command|commands|arguments|actions|script)\b|commandline|cmdline/.test(low)) type = "code";
        else if (v.length && v.filter((x) => CELL_PATH.test(x)).length >= v.length * 0.7) type = "path";
        return { id: "c" + i, i, name, label: nice, type, codes: (live && live.codes && live.codes[name]) || null, day: type !== "time" && /date/i.test(name) && of((x) => /^(?:19|20)\d\d[01]\d[0-3]\d$/.test(x)), empty: !v.length };
      });
    }

    function rowsOf(doc, by, head, from, given) {
      const { title, live, notes } = given, name = (s) => s.replace(/^\uFEFF/, "").trim();
      const all = records(doc.u, by.charCodeAt(0), from), split = given.split || ((s) => fields(s, by)), names = head.slice(0, LOOK.columns).map(name);
      if (head.length > LOOK.columns) notes.push(`Only the first ${LOOK.columns} of its ${count(head.length)} columns are shown.`);
      const line = (i) => split(doc.text(all.at[i], all.at[i + 1]));
      const n = all.n, near = [];
      for (let k = 0; k < Math.min(n, 600); k++) near.push(line(n <= 600 ? k : Math.floor(k * n / 600)));
      for (const r of near) while (names.length < Math.min(r.length, 200)) names.push("Column " + (names.length + 1));
      let order = "", either = false;
      for (const r of near) for (const v of r) { const s = v.length < 60 ? stamp(v) : null; if (s && s.big) order = order || s.big; if (s && s.either) either = true; }
      const cols = columnsOf(names, near, live, order);
      // A column called Key is a name when there is a Value beside it.
      const valueAt = names.findIndex((x) => /^value$/i.test(x)), nameAt = valueAt < 0 ? -1 : names.findIndex((x) => /^(?:name|key|setting|property)$/i.test(x)), other = names.findIndex((x, i) => i !== nameAt && /^(?:name|setting)$/i.test(x));
      const hides = names.map((x, i) => secretName(x) && !(i !== valueAt && valueAt >= 0 && /^key$/i.test(x)));
      let hid = false;
      function safeRow(r) {
        if (r.length > names.length) r.length = names.length;
        for (let i = 0; i < r.length; i++) {
          const v = r[i];
          if (!v) continue;
          const secret = (hides[i] && secretValue(names[i], v)) || (i === valueAt && [nameAt, other].some((k) => k >= 0 && secretValue(r[k] || "", v)));
          const said = secret ? HID : v.length < 4 || !/[a-z]/i.test(v) ? v : clean(v);
          if (said !== v) { hid = true; r[i] = said; }
        }
        return r;
      }
      const kept = n <= LOOK.kept ? Array.from({ length: n }, () => null) : null;
      const row = (i) => (kept ? kept[i] || (kept[i] = safeRow(line(i))) : safeRow(line(i)));
      const cellOf = (c, v) => {
        if (v === undefined) v = "";
        if (c.type === "time") { const s = whenOf(v, order); return s && !/^(?:0001|1601)-/.test(v) ? s.t : 0; }
        if (c.type === "number" || c.type === "size") return NUMBER.test(v) ? Number(v) : cut(v, 299);
        if (c.day && /^\d{8}$/.test(v)) return `${v.slice(0, 4)}-${v.slice(4, 6)}-${v.slice(6)}`;
        if (c.codes && c.codes[v.trim()]) return `${v.trim()}: ${c.codes[v.trim()]}`;
        return cut(v.length > 2000 ? v.slice(0, 2000).replace(/[\r\n]+/g, " ") : v.replace(/[\r\n]+[ \t]{0,40}/g, " "), 299);
      };
      if (!n) return { view: () => ({ title, columns: cols.map(({ id, label: l, type }) => ({ id, label: l, type })), rows: [], total: 0, filters: [], notes: [...notes, "The table has its column names and no rows."] }) };

      // One row of many settings reads better downwards.
      if (n === 1 && cols.length > 6) {
        const r = row(0), said = cols.map((c) => { const v = cellOf(c, r[c.i]); return [c.label, c.type === "time" ? (v ? clock(v) + (/(?:Z|\+00:00|UTC)$/.test(r[c.i]) ? " UTC" : "") : "") : c.type === "size" || c.type === "number" ? r[c.i] || "" : v, r[c.i] || ""]; });
        return { view(ask) {
          const q = String((ask && ask.q) || "").trim().toLowerCase(), hit = said.filter((x) => !q || x.join("\n").toLowerCase().includes(q)), offset = Math.max(0, +(ask && ask.offset) || 0);
          return { title, columns: [{ id: "k", label: "What", type: "text", sort: false }, { id: "v", label: "Value", type: "text", sort: false }], rows: hit.slice(offset, offset + Math.min(2000, (ask && ask.limit) || 200)).map(([k, v, whole]) => ({ cells: [k, v], more: whole.length > 299 ? [{ label: k, value: whole }] : [] })), total: hit.length, filters: [], notes: hid ? [...notes, HIDES] : notes };
        } };
      }

      // Which columns have few enough different values to pick from. All rows are looked at, so the counts are exact.
      const may = cols.filter((c) => !["time", "size", "path"].includes(c.type) && !c.empty && !hides[c.i] && !(c.type === "number" && !c.codes)), facets = may.map((c) => ({ id: c.id, label: c.label, c, values: [], at: new Map(), codes: new Uint8Array(n), long: 0 }));
      through(doc, all.at, n, (s, i) => {
        const r = split(s);
        for (const f of facets) {
          if (!f.at) continue;
          const v = r[f.c.i] || "";
          if (!v) continue;
          let code = f.at.get(v);
          if (!code) {
            if (f.at.size >= LOOK.choices || v.length > 200) { f.at = null; continue; }
            f.at.set(v, code = f.at.size + 1);
            f.long = Math.max(f.long, v.length);
          }
          f.codes[i] = code;
        }
      });
      const first = (live && live.first) || [], rank = (c) => { const i = first.indexOf(c.name); return i >= 0 ? i : (c.empty ? 2000 : 1000) + c.i; };
      const ordered = cols.slice().sort((a, b) => rank(a) - rank(b)), shown = ordered.filter((c, i) => i < LOOK.shown && (i < 2 || !c.empty)), rest = ordered.filter((c) => !shown.includes(c));
      const useful = facets.filter((f) => f.at && f.at.size > 1 && f.at.size < n && f.at.size <= Math.max(2, n / 2) && f.long <= 120).sort((a, b) => rank(a.c) - rank(b.c)).slice(0, LOOK.facets);
      for (const f of useful) {
        const seen = new Map();
        // Choices are made from what may be shown, so two that are hidden become one.
        const to = [...f.at.keys()].map((v) => { const said = clean(v); if (!seen.has(said)) { seen.set(said, seen.size + 1); f.values.push(said); } return seen.get(said); });
        for (let i = 0; i < n; i++) if (f.codes[i]) f.codes[i] = to[f.codes[i] - 1];
        f.words = (v) => String(cellOf(f.c, v));
      }
      if (all.more) notes.push(`Only the first ${count(LOOK.rows)} rows are shown.`);
      if (either && !order) notes.push("Every date in this file could be read with the day or the month first. The day is taken to be first unless the time has AM or PM.");
      const zoneless = cols.some((c) => c.type === "time" && near.some((r) => { const s = whenOf(r[c.i] || "", order); return s && !s.zoned; }));
      if (zoneless && !live) notes.push("The times are as the file writes them. It does not say which time zone they are in.");
      if (hides.some(Boolean)) hid = true;
      if (live && live.note && cols.some((c) => c.type === "time")) notes.push("The times are UTC.");
      const start = cols.find((c) => live && c.name === live.sort && !c.empty);
      return table({ title, notes, n, hid: () => hid, columns: shown.map(({ id, label: l, type }) => ({ id, label: l, type })), facets: useful, sort: start ? start.id : "", desc: true,
        find(q) {
          const has = new Uint8Array(n), loose = q.includes('"') || HID.includes(q) || cols.some((c) => c.codes || c.day), as = /^\d{4}-\d\d-\d\d \d/.test(q) ? q.replace(" ", "t") : q;
          through(doc, all.at, n, (s, i) => {
            if (!loose) { const low = s.toLowerCase(); if (!low.includes(q) && !low.includes(as)) return; }
            // What is hidden cannot be searched for either.
            const r = kept ? row(i) : safeRow(split(s)), text = cols.map((c) => (c.codes || c.day ? cellOf(c, r[c.i]) : r[c.i] || "")).join("\n").toLowerCase();
            if (text.includes(q) || text.includes(as)) has[i] = 1;
          });
          return has;
        },
        order(id, found) {
          const c = cols.find((x) => x.id === id), cells = new Array(found.length), place = new Int32Array(kept ? 0 : n).fill(-1);
          if (kept) for (let k = 0; k < found.length; k++) cells[k] = row(found[k])[c.i] || "";
          else { for (let k = 0; k < found.length; k++) place[found[k]] = k; through(doc, all.at, n, (s, i) => { if (place[i] >= 0) cells[place[i]] = split(s)[c.i] || ""; }); if (hides[c.i]) cells.fill(HID); }
          if (c.type === "time") return cells.map((v) => cellOf(c, v));
          if (cells.every((v) => !v || (NUMBER.test(v) && (c.type !== "text" || !v.includes("."))))) return cells.map((v) => (v ? Number(v) || Number.MIN_VALUE : ""));
          return cells.map(natural);
        },
        row(i) {
          const r = row(i), whole = (c) => { const v = r[c.i] || "", said = cellOf(c, v); return c.type === "time" ? said || v : typeof said === "string" && (c.codes || c.day) ? said : v; };
          return { cells: shown.map((c) => cellOf(c, r[c.i])), more: [...shown.filter((c) => (r[c.i] || "").length > 299 || (c.type === "time" && r[c.i] && !cellOf(c, r[c.i]) && !/^(?:0001|1601)-/.test(r[c.i]))).map((c) => ({ label: c.label, value: cut(r[c.i], LOOK.line) })),
            ...rest.filter((c) => r[c.i]).map((c) => ({ label: c.label, value: typeof whole(c) === "string" ? cut(whole(c), LOOK.line) : whole(c), ...(c.type === "text" ? {} : { type: c.type }) }))] };
        } });
    }

    // Which character parts the columns, or "" when this is not a table. A file called .csv only needs a first line with
    // one in it; any other must have the same number on every line, and names in its first.
    function parted(doc, name) {
      const sure = /\.(?:csv|tsv|tab)$/i.test(name), head = doc.text(0, Math.min(doc.u.length, 65536)), some = head.split(/\r?\n/).slice(0, 21);
      if (doc.u.length > 65536) some.pop();
      while (some.length && !some[some.length - 1].trim()) some.pop();
      let best = "", most = 0;
      for (const by of [",", "\t", ";", "|"]) {
        const n = fields(some[0] || "", by).length;
        if (n < 2) continue;
        if (!sure) {
          const f = fields(some[0], by).map((x) => x.trim());
          if (some.length < 3 || n < 3 || new Set(f).size < n || f.some((x) => !/^[\p{L}_#*(][\p{L}\p{N} _.()\/#%&*?-]{0,59}$/u.test(x) || (x.match(/\s/g) || []).length > 4) || some.some((l) => fields(l, by).length !== n)) continue;
        }
        if (n > most) { best = by; most = n; }
      }
      if (!best && sure && some.length && /\S/.test(some[0]) && some[0].length < 200) return some.length > 1 ? "," : ""; // one column
      return best;
    }

    // ---- a log: each line that starts with a time is a row, and the lines under it belong to it
    function logOf(doc, where, title, notes) {
      const { at, n, more } = starts(doc.u), look = Math.min(n, 400);
      let timed = 0, told = 0, order = "", either = false, zoned = 0;
      const each = (i) => doc.text(at[i], Math.min(at[i + 1], at[i] + 400));
      for (let i = 0; i < look; i++) {
        const line = each(i);
        if (!line.trim()) continue;
        told++;
        const s = stamp(line, "", where.modified);
        if (!s) continue;
        if (s.t || s.big) timed++;
        if (s.big) order = order || s.big;
        if (s.either) either = true;
        if (s.zoned) zoned++;
      }
      if (timed < 2 || timed < told * 0.25) return null;
      const rows = new Uint32Array(n + 1), first = new Uint32Array(n + 1), when = new Float64Array(n), level = new Uint8Array(n), LEVELS = ["Error", "Warning", "Information", "Detail"];
      let r = 0, up = true, last = 0, levels = 0;
      through(doc, at, n, (s, i) => {
        const c = stamp(s.length > 400 ? s.slice(0, 400) : s, order, where.modified);
        if (!c || !c.t) { if (!r) { rows[0] = at[i]; first[0] = i; r = 1; } return; }
        rows[r] = at[i];
        first[r] = i;
        when[r] = c.t;
        if (c.t < last) up = false;
        last = c.t;
        const g = /\b(?:(fatal|critical|error|err|eror)|(warn(?:ing)?|wrn)|(info(?:rmation)?|inf|notice)|(debug|trace|verbose|dbg|dbug))\b/i.exec(s.slice(0, c.end + 60).replace(/^.{0,400}?"level":/, ""));
        if (g) { level[r] = g[1] ? 1 : g[2] ? 2 : g[3] ? 3 : 4; levels++; }
        r++;
      });
      rows[r] = at[n];
      if (either && !order) notes.push("Every date in this file could be read with the day or the month first. The day is taken to be first unless the time has AM or PM.");
      if (zoned < timed) notes.push("The times are as the file writes them. It does not say which time zone they are in.");
      if (more) notes.push(`Only the first ${count(LOOK.rows)} lines are shown.`);
      const said = (s) => { const one = lineOf(), out = []; for (const line of s.replace(/[\r\n]+$/, "").split(/\r?\n/)) { const x = one(line.length > LOOK.line ? line.slice(0, LOOK.line) + "…" : line); if (x !== null) out.push(x); } return out; };
      const whole = (i) => doc.text(rows[i], Math.min(rows[i + 1], rows[i] + 200000));
      const facets = levels > r / 2 ? [{ id: "level", label: "Level", values: LEVELS, codes: level }] : [];
      let hid = false;
      return table({ title, notes, n: r, facets, hid: () => hid, columns: [{ id: "t", label: "When", type: "time" }, { id: "line", label: "Line", type: "text", sort: false }], sort: "t", desc: false, inOrder: up ? "t" : "",
        find: finder(doc, rows, r, (s) => said(s).join("\n")),
        order: (id, found) => found.map((i) => when[i]),
        row(i) {
          const all = said(whole(i));
          hid = hid || all.some((x) => x.includes(HID));
          const s = when[i] && !/^\s*\{/.test(all[0] || "") ? stamp(all[0] || "", order, where.modified) : null, text = (s ? all[0].slice(s.end).replace(/^[\s\]:,"'|-]+/, "") : all[0] || "") || all[0] || "";
          return { cells: [when[i], cut(tidy(text, 299), 299)], more: [...(all.length > 1 || text.length > 299 ? [{ label: all.length > 1 ? "All of it" : "Whole line", value: cut(all.join("\n"), 200000) }] : []), { label: "Line number", value: count(first[i] + 1) }] };
        } });
    }
    // Which rows have some words in them. What is hidden cannot be searched for either.
    const finder = (doc, at, n, said) => (q) => {
      const has = new Uint8Array(n), odd = HID.includes(q);
      through(doc, at, n, (s, i) => { if ((odd || s.toLowerCase().includes(q)) && said(s).toLowerCase().includes(q)) has[i] = 1; });
      return has;
    };

    // ---- anything else is text
    const textView = (title, text, notes) => ({ view: () => ({ title, at: "", crumbs: [], branches: [], columns: [], rows: [], total: 0, filters: [], text, notes }) });
    function textOf(doc, title, notes, one) {
      if (doc.u.length > LOOK.text) return linesOf(doc, title, notes);
      const out = [], text = doc.text(0, doc.u.length);
      let size = 0;
      for (const line of text.split(/\r\n|\n|\r/)) {
        const said = one(line.length > LOOK.line ? line.slice(0, LOOK.line) + `… (${count(line.length - LOOK.line)} more characters on this line)` : line);
        if (said === null) continue;
        out.push(said);
        size += said.length + 1;
      }
      const all = out.join("\n");
      if (all.includes(HID) && !text.includes(HID)) notes.push(HIDES);
      return size ? textView(title, all, notes) : null;
    }
    // Too long to draw as one page: a row for each line, so that all of it can still be searched.
    function linesOf(doc, title, notes) {
      const { at, n, more } = starts(doc.u), keys = [];
      // Where a private key starts and ends, as its middle lines do not say what they are.
      for (let i = 0, from = -1; i < n; i++) {
        let p = at[i];
        while (doc.u[p] === 32 || doc.u[p] === 9) p++;
        if (doc.u[p] !== 45 || doc.u[p + 4] !== 45) continue;
        const line = doc.text(p, Math.min(at[i + 1], p + 80));
        if (/^-----BEGIN .*PRIVATE KEY/.test(line)) from = i; else if (from >= 0 && /^-----END /.test(line)) { keys.push([from, i]); from = -1; }
      }
      const inKey = (i) => { let lo = 0, hi = keys.length - 1; while (lo <= hi) { const mid = (lo + hi) >> 1; if (keys[mid][1] < i) lo = mid + 1; else if (keys[mid][0] >= i) hi = mid - 1; else return keys[mid][1] !== i; } return false; };
      const said = (s, i) => (inKey(i) ? HID : clean(s.length > LOOK.line ? s.slice(0, LOOK.line) + "…" : s.replace(/[\r\n]+$/, "")));
      notes.push("This file is long, so each of its lines is a row. The search looks through all of them.", HIDES);
      if (more) notes.push(`Only the first ${count(LOOK.rows)} lines are shown.`);
      return table({ title, notes, n, facets: [], columns: [{ id: "n", label: "Line", type: "number" }, { id: "line", label: "Text", type: "code", sort: false }], sort: "n", desc: false, inOrder: "n",
        find(q) { const has = new Uint8Array(n), odd = HID.includes(q); through(doc, at, n, (s, i) => { if ((odd || s.toLowerCase().includes(q)) && said(s, i).toLowerCase().includes(q)) has[i] = 1; }); return has; },
        order: (id, found) => found.map((i) => i + 1),
        row(i) { const s = said(doc.text(at[i], Math.min(at[i + 1], at[i] + 200000)), i); return { cells: [i + 1, cut(s, 299)], more: s.length > 299 ? [{ label: "Whole line", value: s }] : [] }; } });
    }
    // rclone's settings are shown from a list of names that are safe, as what a secret is called differs for each service.
    const RCLONE_SHOWN = /^(?:type|provider|user|host|port|region|bucket|team_drive|drive_id|drive_type|root_folder_id|scope|location_constraint|acl|storage_class|vendor|server_side_encryption|filename_encryption|directory_name_encryption|chunk_size|upload_cutoff|upload_concurrency|remote|upstreams|url|endpoint|account|project_number|shell_type|md5sum_command|sha1sum_command|disable_hashcheck|tls|explicit_tls|concurrency)$/i;
    function rcloneText(text) {
      const kinds = sections(text).map((s) => s.values.get("type") || "");
      let at = -1;
      return text.split(/\r?\n/).map((line) => {
        const s = line.trim(), m = /^(\s*)([^=\s][^=]{0,80}?)(\s*=\s*)(.*)$/.exec(line);
        if (/^\[.*\]$/.test(s)) { at++; return `[${safe(s.slice(1, -1), 100)}]`; }
        if (!s || s.startsWith("RCLONE_ENCRYPT_V")) return s;
        if (/^[#;]/.test(s)) return clean(line);
        if (!m) return HID;
        const name = m[2].toLowerCase(), v = m[4].trim();
        // For most services an account number is half of a sign-in.
        let said = !RCLONE_SHOWN.test(name) || (name === "account" && !/^azure/i.test(kinds[at] || "")) ? (PLAIN.test(v) ? v : HID) : name === "url" || name === "endpoint" ? safeUrl(v) : name === "host" ? hostOnly(v) : /^(?:remote|upstreams)$/.test(name) && /[=,"']/.test(v) ? HID : safe(v);
        if (said === HIDDEN) said = HID;
        return m[1] + m[2] + m[3] + said;
      }).join("\n");
    }

    function look(bytes, given) {
      const { where, route } = placed(given), doc = bytes && bytes.length ? paper(bytes) : null;
      if (!doc) return null;
      const at = (where.folder ? where.folder.toLowerCase() + "\\" : "") + where.name.toLowerCase(), title = route ? route[1] : where.name || "Text file", notes = [], length = doc.u.length;
      // A table
      const bare = BARE.find(([rx]) => rx.test(at));
      if (bare) return rowsOf(doc, bare[1], bare[2], 0, { title, notes: [bare[3]], live: bare[4] });
      const top = doc.text(0, Math.min(length, 20000)), began = top.replace(/^\uFEFF/, "").trimStart();
      const fieldsLine = /^#Fields:[ \t]*(\S[^\r\n]*)/m.exec(top);
      if (fieldsLine && began[0] === "#") return webLog(doc, fieldsLine, top, title, notes);
      const liveName = /\.csv$/i.test(where.name) && where.name.slice(0, -4).toLowerCase(), live = liveName && Object.prototype.hasOwnProperty.call(LIVE, liveName) && (/(?:^|\\)live$/i.test(where.folder) || !where.folder) ? LIVE[liveName] : null;
      const by = !/^[<{]/.test(began) && !/^\[\s*[{\["]/.test(began) ? parted(doc, where.name) : "";
      if (by) {
        // Some programs put sep=; on a line of its own first.
        const sep = /^sep=(.)\r?\n/i.exec(began), skip = sep ? doc.u.indexOf(10) + 1 : 0, mark = sep ? sep[1] : by, one = records(doc.u.subarray(0, Math.min(length, skip + 2097152)), mark.charCodeAt(0), skip);
        if (one.n) return rowsOf(doc, mark, fields(doc.text(one.at[0], one.at[1]), mark), one.at[1], { title: live ? live.title : title, live, notes: live ? [live.note] : notes });
      }
      if (route && /^rclone/.test(route[1])) { const said = rcloneText(doc.text(0, Math.min(length, LOOK.text))); return textView(title, said, said.includes(HID) ? [HIDES] : notes); }
      // JSON
      const isJson = /^(?:\{\s*(?:"(?:[^"\\]|\\.){0,300}"\s*:|\})|\[\s*(?:[{\["\]]|-?\d+(?:\.\d+)?\s*[,\]]|true\b|false\b|null\b))/.test(began);
      if (isJson) {
        const part = doc.text(0, Math.min(length, LOOK.whole));
        let sound = false;
        if (length <= LOOK.whole) try { JSON.parse(part.replace(/^\uFEFF/, "")); sound = true; } catch (e) { /* looked at below */ }
        const each = !sound && /^\{[^\n]*\}\s*\n\s*\{/.test(began.slice(0, 20000)); // one record on each line
        if (!each && (sound || /\.json$/i.test(where.name) || length > LOOK.whole || !/^\[/.test(began))) {
          const got = json(part.replace(/^\uFEFF/, ""), LOOK.text);
          if (length > LOOK.whole || got.text.length >= LOOK.text) notes.push("The file is large: only the first part of it is shown.");
          else if (!sound) notes.push("The file is damaged or cut short, so it is shown as far as it can be read.");
          if (got.text.includes(HID)) notes.push(HIDES);
          return textView(title, got.text, notes);
        }
      }
      // XML and web pages
      if (/^<(?:\?xml|!doctype|!--|[A-Za-z][\w:.-]*[\s>\/])/i.test(began)) {
        const said = xml(doc.text(0, Math.min(length, LOOK.text)).replace(/\r\n/g, "\n"));
        if (length > LOOK.text) notes.push("The file is large: only the first part of it is shown.");
        if (said.includes(HID)) notes.push(HIDES);
        return textView(title, said.replace(/-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[^-]*/g, "-----BEGIN PRIVATE KEY----- " + HID + " "), notes);
      }
      return logOf(doc, where, title, notes) || textOf(doc, title, notes, lineOf());
    }
    // A line that is JSON by itself is read as JSON: a name there says more than the words around it.
    function lineOf() { const one = cleaner(); return (line) => (/^\s*\{\s*"/.test(line) ? json(line, LOOK.line * 2, true).text : one(line)); }

    // The logs of web servers and of the Windows firewall name their own columns, parted by spaces.
    const SPACED = { sort: "When", first: ["When", "action", "src-ip", "dst-ip", "dst-port", "protocol", "path", "src-port", "c-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "sc-status", "cs-username", "cs(User-Agent)"],
      names: { "src-ip": "From", "dst-ip": "To", "src-port": "From port", "dst-port": "To port", path: "Direction", "s-ip": "Server address", "s-port": "Port", "c-ip": "Client address", "cs-method": "Method", "cs-uri-stem": "Page", "cs-uri-query": "Query", "cs-username": "Account", "cs(user-agent)": "Browser", "cs(referer)": "Came from", "cs(cookie)": "Cookie", "sc-status": "Status", "sc-bytes": "Bytes sent", "cs-bytes": "Bytes received", "time-taken": "Took (thousandths of a second)" } };
    function webLog(doc, line, top, title, notes) {
      const names = line[1].trim().split(/\s+/), d = names.indexOf("date"), t = names.indexOf("time"), both = d >= 0 && t === d + 1, utc = !/^#Time Format:\s*local/im.test(top);
      if (both) names.splice(d, 2, "When");
      const split = (s) => { if (s[0] === "#") return []; const f = s.replace(/\r?\n$/, "").split(" ").map((x) => (x === "-" ? "" : x)); if (both) f.splice(d, 2, `${f[d] || ""} ${f[t] || ""}`.trim()); return f; };
      notes.push(utc ? "Web servers write these times in UTC unless they were set up otherwise." : "The file says its times are the machine's own local time.", "The lines that start with # are left out.");
      // The lines about the file itself come again each time the program starts.
      const all = starts(doc.u), keep = [];
      for (let i = 0; i < all.n; i++) { const c = doc.u[all.at[i]]; if (c !== 35 && c !== 10 && c !== 13) keep.push(i); }
      const size = keep.reduce((sum, i) => sum + all.at[i + 1] - all.at[i], 0), u = doc.wide ? new Uint16Array(size) : new Uint8Array(size);
      let p = 0;
      for (const i of keep) { u.set(doc.u.subarray(all.at[i], all.at[i + 1]), p); p += all.at[i + 1] - all.at[i]; }
      const dec = new TextDecoder(doc.wide ? "utf-16le" : isUtf8(u) ? "utf-8" : "windows-1252", { ignoreBOM: true });
      return rowsOf({ u, wide: doc.wide, text: (x, y) => dec.decode(u.subarray(x, y)) }, " ", names, 0, { title, notes, split, live: SPACED });
    }
    // Whether ``read`` has something to say about a file, from its folder and name in lower case.
    const knows = (at) => ROUTES.some(([rx]) => rx.test(at));
    return { read, look, knows, hide };
  }
  (root.TRAWL_READERS || (root.TRAWL_READERS = {})).text = reader;
})(typeof window !== "undefined" ? window : globalThis);
