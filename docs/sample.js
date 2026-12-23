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
  const home = (who) => "Users\\" + who, roam = (who) => home(who) + "\\AppData\\Roaming", local = (who) => home(who) + "\\AppData\\Local";
  const ran = (program, first, last = first) => add(PF, `${program.toUpperCase()}-${hex()}.pf`, between(4000, 60000), first, last);
  const STARTUP = "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";
  const PORTAL = "inetpub\\wwwroot\\portal", COMPILED = W + "\\Microsoft.NET\\Framework64\\v4.0.30319\\Temporary ASP.NET Files\\portal\\3f9a1c07\\b21e88d4";
  const compiled = (when) => add(COMPILED, `App_Web_${hex().toLowerCase()}.dll`, between(8e3, 4e4), when);
  // The commands someone runs to see where they are, a few seconds apart.
  const look = (day, at, more = []) => ["whoami.exe", "nltest.exe", "systeminfo.exe", "quser.exe", ...more].forEach((program, i) => ran(program, d(day, `${at}:${two(5 + i * 9)}`)));
  // Folders and files opened by hand leave a shortcut each.
  const recent = (who, day, hour, names) => names.forEach((name) => add(roam(who) + "\\Microsoft\\Windows\\Recent", name + ".lnk", 900, d(day, clock(hour))));
  // The first sign-in of an account at this machine makes its profile.
  const profile = (who, made, last) => { add(home(who), "NTUSER.DAT", 26e4, made, last); add(local(who) + "\\Microsoft\\Windows", "UsrClass.dat", 3e5, made, last); };

  // An ordinary server before anything happened. ``end`` is the day the listing was taken, ``stolen`` the day and
  // hour the saved passwords were opened, ``cleared`` when the Security log was emptied, ``typed`` when the
  // administrator's PowerShell history last changed, ``web`` the days of March with web server logs and the big
  // ones among them, and ``support`` the last TeamViewer session: its log, its list of sessions, its last run.
  function server({ end, stolen = null, cleared = "", typed = "", web = [0, {}], support = null }) {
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
    // The IT supplier's TeamViewer, there since 2024.
    const [tvLog, tvList, tvRan] = support || ["2026-02-20 15:40:00", "2026-02-20 15:41:00", "2026-02-20 15:30:00"];
    add("Program Files\\TeamViewer", "TeamViewer.exe", 6e7, "2024-06-03 10:00:00");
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
      add(roam(who) + "\\Microsoft\\Protect\\S-1-5-21-1111111111-2222222222-3333333333-110" + who.length, `${hex()}-${hex(4)}-${hex(4)}-${hex(4)}-${hex(12)}`.toLowerCase(), 740, "2025-12-01 09:00:00", "2025-12-01 09:00:00", read());
    }
    for (let i = 0; i < 30; i++) add(roam(pick([J, S])) + "\\Microsoft\\Windows\\Recent", `${pick(["Minutes", "Budget", "Rota", "Quote", "Agenda"])} ${between(100, 999)}.lnk`, 900, `2025-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`);
    for (let i = 0; i < 6; i++) add("$Recycle.Bin\\S-1-5-21-1111111111-2222222222-3333333333-1104", `$I${hex(6)}.docx`, 130, `2025-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`);
    add(PD + "\\Microsoft\\Windows Defender\\Support", "MPLog-20210914-090000.log", 9e6, BUILT, d(end, "01:40:00"));
    for (const who of [A, B]) add(roam(who) + "\\Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 4e3, "2022-04-04 12:00:00", who === A && typed ? typed : "2025-09-09 08:30:00");
    for (const name of ["svchost.exe", "lsass.exe", "services.exe", "winlogon.exe", "kernel32.dll", "ntdll.dll", "cmd.exe", "mstsc.exe", "finger.exe"]) add(SYS, name, between(5e4, 2e6), BUILT);
    for (let i = 0; i < 40; i++) add(pick(["Program Files\\Example Backup", "Program Files\\Example Backup\\bin", "Program Files\\Common Files\\Example", SYS + "\\drivers"]), `${pick(["agent", "module", "driver", "helper", "service"])}${between(10, 99)}.${pick(["dll", "exe", "sys"])}`, between(2e4, 4e6), `${between(2021, 2025)}-${two(between(1, 12))}-${between(10, 28)} ${clock(between(10, 17))}`);
  }

  // Each break-in: what the chooser says, the story in order, the files that were opened and when (day, hour,
  // which folders), and ``tell``, which writes the files it left.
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
        add(PUB, "rclone.exe", 58e6, d(5, "22:30:10"));
        add(home(J) + "\\.config\\rclone", "rclone.conf", 620, d(5, "22:31:02"), d(5, "22:31:40"));
        ran("rclone.exe", d(5, "22:33:07"), d(5, "23:40:22"));
        recent(J, 5, 22, ["HR", "Staff files", "Payroll", "Payslips"]);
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
        ["Mon 9 Mar, 00:40", "7-Zip packs 1.4 GB into Windows\\Temp, and the archive is copied into the uploads folder so it can be fetched through the web site. That night's web log is ten times its usual size. Customer files are opened in the same hours."],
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
        ["06:55", "wevtutil clears the event logs and vssadmin removes the shadow copies."],
      ],
      tell() {
        const X = "support", MUSIC = home(X) + "\\Music";
        server({ end: 16, cleared: d(15, "06:55:10") });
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
        recent(X, 15, 4, ["HR", "Payroll", "Finance", "Bank", "Customers"]);
        ran("cmd.exe", "2023-01-01 10:02:00", d(15, "06:54:50")); ran("wevtutil.exe", d(15, "06:55:02")); ran("vssadmin.exe", d(15, "06:56:10"));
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
        const M = "m.madeup";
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
        recent(M, 11, 22, ["Finance", "Bank", "HR", "Payroll", "Legal"]);
        add(TASKS, "UpdateCheckSvc", 3400, d(12, "03:20:00"));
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
        recent(J, 21, 0, ["HR", "Staff files", "Payroll", "Finance", "Bank"]);
        ran("7z.exe", d(21, "00:40:01"), d(21, "00:55:30"));
        add(PUB + "\\Documents", "scan.7z", 12e8, d(21, "00:41:00"), d(21, "00:55:00"));
        add(home(J) + "\\Downloads", "AnyDesk.exe", 53e5, d(21, "01:30:40"));
        add("Program Files (x86)\\AnyDesk", "AnyDesk.exe", 53e5, d(21, "01:31:10"));
        add(PD + "\\AnyDesk", "ad_svc.trace", 48e3, d(21, "01:32:01"), d(21, "02:09:00"));
        add(PD + "\\AnyDesk", "connection_trace.txt", 400, d(21, "01:35:12"));
        ran("anydesk.exe", d(21, "01:31:20"), d(21, "01:35:00"));
        add(PD + STARTUP, "AnyDesk.lnk", 1200, d(21, "01:31:15"));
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
        recent(S, 18, 22, ["Customers", "Accounts", "Finance", "Bank"]);
        add(PUB, "clean.bat", 300, d(18, "23:49:30"), d(18, "23:49:30"), "", "gone");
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
        ["Wed 11 Mar", "Ways back in: scheduled tasks, start-up items, a sign-in script, and two programs with their created times set back."],
        ["Thu 12 Mar", "The shares are read and packed into archives."],
        ["Fri 13 Mar", "Sending it out with MEGAsync, rclone and WinSCP."],
        ["Sat 14 Mar", "Logs cleared, shadow copies removed, tools deleted."],
        ["Fri 20 Mar", "Back again through AnyDesk."],
      ],
      tell() {
        server({ end: 14, stolen: [9, 22], cleared: d(14, "02:02:09"), typed: d(10, "23:35:00") });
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
      add(PUB, "ngrok.exe", 25e6, d(10, "22:02:00")); add(local(J) + "\\ngrok", "ngrok.yml", 300, d(10, "22:03:00")); ran("ngrok.exe", d(10, "22:03:30"), d(13, "23:50:00"));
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
      add(roam(J) + "\\Microsoft\\Windows\\Recent\\AutomaticDestinations", "5f7b5f1e01b83767.automaticDestinations-ms", 3e4, "2022-01-01 10:00:00", d(12, "23:22:30"));
      ran("7z.exe", d(12, "22:50:01"), d(12, "23:52:30")); ran("winrar.exe", d(12, "23:10:00"));
      add("PerfLogs", "hr_staff_files.7z", 24e8, d(12, "22:52:40"), d(12, "23:20:00"));
      add(PD, "customers.rar", 88e7, d(12, "23:12:00"), d(12, "23:30:00"));
      add(PUB, "finance_2026.7z", 11e8, d(12, "23:22:00"), d(12, "23:40:00"));
      add(W + "\\Temp", "payroll.zip", 61e7, d(12, "23:41:00"), d(12, "23:55:00"), "", "gone");
      // Friday 13 March: sending it out.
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
    const [day, hour, what] = chosen.took, before = d(day, "00:00:00");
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
      if (kept) kept.rows.push({ entry, up, folder, name, created, changed, flag, born, lost });
      const text = [entry++, 1, flag === "gone" ? "False" : "True", up, up === 5 ? 5 : 1, quote(folder ? ".\\" + folder : "."), quote(name), dot > 0 ? name.slice(dot) : "", Math.round(bytes), "False", "False",
        stamp(created, flag === "back"), stamp(born), stamp(changed), stamp(changed), stamp(opened)].join(",");
      return lost ? null : text;
    };
    // Most of the files in those folders were opened in the two hours they were taken.
    const lines = rows.map(([path, bytes, when], i) => {
      const cut = path.lastIndexOf("\\");
      return line([path.slice(3, cut), path.slice(cut + 1), bytes, when, when, what.test(path) && when < before && i % 3 ? d(day, `${two(hour + i % 2)}:${10 + i % 50}:${10 + i % 47}`) : when]);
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

  // ---- a made-up collection: the listing, with the change journal, Prefetch files and Recycle Bin records a
  // collector would bring back with it. They are written in the files' own formats, so the page reads them as it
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
      const own = others.find((o) => o.name.toUpperCase() === exe), home = own ? own.folder.toUpperCase() : "WINDOWS\\SYSTEM32";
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
    return out;
  }
  return { cells: [...cells.values()], stories: STORIES.map(({ id, title, days, line, steps }) => ({ id, title, days, line, steps })), file, collection };
})();
