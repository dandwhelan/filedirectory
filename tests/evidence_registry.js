// Runs docs/evidence/registry.js in Node on made-up registry hives and prints what it read, as JSON.
// tests/test_evidence_registry.py reads it. Every name, account and address here is made up.
// Usage: node evidence_registry.js <repo> make <folder> [times.json]   write the made-up hives; times.json gives every key its time
//        node evidence_registry.js <repo> read <hive>=<file> ...       read hives on disk, as if they were the made-up ones
//        node evidence_registry.js <repo> damaged [times]              cut short, scrambled and looping hives: nothing may hang or crash
//        node evidence_registry.js <repo> logs <folder>                hives that are behind their .LOG files, each odd in one way; writes them too
//        node evidence_registry.js <repo> look                         one hive opened to walk through and search
const path = require("path"), fs = require("fs");
const [root, what, ...rest] = process.argv.slice(2);
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
global.window = {};
require(path.resolve(root, "docs", "evidence", "registry.js"));
require(path.resolve(root, "docs", "evidence", "registry.make.js"));
// As the worker gets them: from their text alone.
const R = new Function("return (" + window.TRAWL_READERS.registry.toString() + ")()")();
const M = new Function("return (" + window.TRAWL_MAKERS.registry.toString() + ")()")();

const at = (text) => Date.parse(text.replace(" ", "T") + "Z") / 1000;
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const SID = "S-1-5-21-1111111111-2222222222-3333333333";
const HASH = Uint8Array.from("NTHASH-NEVER-READ-THIS!", (c) => c.charCodeAt(0)); // stands in for the password hashes in a V value

// The made-up machine FS01, a hive at a time: where the file was, and its keys.
function scenario() {
  const CS = "ControlSet001\\", SVC = CS + "Services\\", USB = CS + "Enum\\USBSTOR\\", TIMES = "\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\";
  const stick = USB + "Disk&Ven_Example&Prod_Flash_Drive&Rev_1.00\\AA00112233445566&0";
  const shim = [{ path: "C:\\Users\\Public\\rclone.exe", modified: at("2026-03-12 23:38:00") }, { path: "\\??\\C:\\ProgramData\\mimikatz.exe", modified: at("2026-03-12 23:20:00") },
    { path: "00000000\t000a000000000000\t0000000000000000\tMicrosoft.Example\t8wekyb3d8bbwe" }, { path: "C:\\Windows\\System32\\cmd.exe", modified: at("2025-10-01 04:00:00") }];
  for (let i = 0; i < 170; i++) shim.push({ path: `C:\\Program Files\\Example Suite\\tool${String(i).padStart(3, "0")}.exe`, modified: at("2025-11-02 09:00:00") + i, data: new Uint8Array(4) });
  const SYSTEM = {
    Select: { values: { Current: 1, Default: 1, LastKnownGood: 1 } },
    [CS + "Control\\ComputerName\\ComputerName"]: { values: { ComputerName: "FS01" } },
    [CS + "Control\\TimeZoneInformation"]: { values: { TimeZoneKeyName: "GMT Standard Time", Bias: 0, ActiveTimeBias: 0xffffffc4 } },
    [CS + "Control\\Windows"]: { values: { ShutdownTime: M.fileTime(at("2026-03-13 01:10:00")) } },
    [CS + "Control\\Terminal Server"]: { values: { fDenyTSConnections: 0 } },
    [CS + "Control\\Terminal Server\\WinStations\\RDP-Tcp"]: { values: { PortNumber: 3390 } },
    [SVC + "SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile"]: { values: { EnableFirewall: 1 } },
    [SVC + "SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile"]: { values: { EnableFirewall: 1 } },
    [SVC + "SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile"]: { values: { EnableFirewall: 0 } },
    [SVC + "PSEXESVC"]: { t: at("2026-03-12 23:35:10"), values: { ImagePath: M.expand("%SystemRoot%\\PSEXESVC.exe"), Start: 3, Type: 0x10, ObjectName: "LocalSystem" } },
    [SVC + "ExampleBackup"]: { t: at("2025-11-02 10:00:00"), values: { ImagePath: M.expand("\"C:\\Program Files\\Example Backup\\agent.exe\" --service"), Start: 2, Type: 0x10, ObjectName: ".\\svc_backup", DisplayName: "Example Backup Agent" } },
    [SVC + "exdrv"]: { t: at("2025-11-02 09:20:00"), values: { ImagePath: M.expand("\\SystemRoot\\System32\\drivers\\exdrv.sys"), Start: 1, Type: 1 } },
    [SVC + "ExNet"]: { t: at("2026-03-12 23:50:00"), values: { ImagePath: M.expand("%SystemRoot%\\System32\\svchost.exe -k netsvcs -p"), Start: 2, Type: 0x20, ObjectName: "NT AUTHORITY\\LocalService" } },
    [SVC + "ExNet\\Parameters"]: { values: { ServiceDll: M.expand("%SystemRoot%\\System32\\exnet.dll") } },
    [SVC + "NoProgram"]: { t: at("2025-11-02 09:20:00"), values: { Start: 3 } },
    [SVC + "bam"]: { t: at("2025-11-02 09:20:00"), values: { ImagePath: M.expand("system32\\drivers\\bam.sys"), Start: 1, Type: 1 } },
    [SVC + "bam\\State\\UserSettings\\" + SID + "-1001"]: { values: { Version: 1, SequenceNumber: 9,
      "\\Device\\HarddiskVolume3\\Users\\Public\\rclone.exe": M.bam(at("2026-03-12 23:41:00")), "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe": M.bam(at("2026-03-12 23:30:00")),
      "Microsoft.Example_8wekyb3d8bbwe": M.bam(at("2026-03-10 09:00:00")) } },
    [SVC + "bam\\UserSettings\\" + SID + "-500"]: { values: { "\\Device\\HarddiskVolume3\\ProgramData\\mimikatz.exe": M.bam(at("2026-03-12 23:22:00")) } },
    [stick]: { t: at("2026-03-12 23:45:00"), values: { FriendlyName: "Example Flash Drive USB Device" } },
    [stick + TIMES + "0064"]: { values: { "": M.usbTime(at("2026-02-01 12:00:00")) } },
    [stick + TIMES + "0066"]: { values: { "": M.usbTime(at("2026-03-12 23:44:00")) } },
    [stick + TIMES + "0067"]: { values: { "": M.usbTime(at("2026-03-12 23:59:00")) } },
    [USB + "Disk&Ven_Generic&Prod_Storage&Rev_0.01\\6&1a2b3c4d&0&_&0"]: { t: at("2025-12-24 16:00:00"), values: { FriendlyName: "Generic Storage USB Device" } },
    [CS + "Control\\Session Manager\\AppCompatCache"]: { values: { AppCompatCache: M.shimCache(shim) } },
  };

  const CV = "Microsoft\\Windows NT\\CurrentVersion", WCV = "Microsoft\\Windows\\CurrentVersion\\", NET = "{0A1B2C3D-0000-4000-8000-00000000E001}";
  const SOFTWARE = {
    [CV]: { values: { ProductName: "Windows 10 Pro", DisplayVersion: "23H2", CurrentBuildNumber: "22631", CurrentBuild: "22631", UBR: 3155, InstallDate: at("2025-11-02 09:14:07"), RegisteredOwner: "Example Ltd", CurrentVersion: "6.3" } },
    [CV + "\\ProfileList\\S-1-5-18"]: { values: { ProfileImagePath: M.expand("%systemroot%\\system32\\config\\systemprofile") } },
    [CV + "\\ProfileList\\" + SID + "-1001"]: { values: { ProfileImagePath: M.expand("C:\\Users\\j.example") } },
    [CV + "\\ProfileList\\" + SID + "-1002"]: { values: { ProfileImagePath: M.expand("C:\\Users\\svc_backup") } },
    [WCV + "Run"]: { t: at("2026-03-12 23:52:00"), values: { SecurityHealth: M.expand("%windir%\\system32\\SecurityHealthSystray.exe"), Updater: "\"C:\\ProgramData\\upd\\updater.exe\" /background" } },
    [WCV + "RunOnce"]: { t: at("2026-03-12 23:53:00"), values: { Cleanup: "cmd.exe /c del C:\\Users\\Public\\stage.bat" } },
    ["WOW6432Node\\" + WCV + "Run"]: { t: at("2025-11-02 11:00:00"), values: { Example32: "C:\\Program Files (x86)\\Example Suite\\tray.exe -min" } },
    [CV + "\\Winlogon"]: { t: at("2026-03-12 23:54:00"), values: { Shell: "explorer.exe", Userinit: "C:\\Windows\\system32\\userinit.exe,C:\\ProgramData\\upd\\logon.exe" } },
    [CV + "\\Image File Execution Options\\sethc.exe"]: { t: at("2026-03-12 23:55:00"), values: { Debugger: "C:\\Windows\\System32\\cmd.exe" } },
    [CV + "\\Image File Execution Options\\notepad.exe"]: { t: at("2025-11-02 09:20:00"), values: { UseFilter: 0 } },
    [WCV + "Uninstall\\ExampleArchiver"]: { t: at("2026-03-01 09:15:00"), values: { DisplayName: "Example Archiver 2.1 (x64)", DisplayVersion: "2.1", Publisher: "Example Software Ltd", InstallDate: "20260301", InstallLocation: "C:\\Program Files\\Example Archiver\\" } },
    [WCV + "Uninstall\\{0A1B2C3D-0000-4000-8000-00000000C001}"]: { t: at("2025-11-02 09:20:00"), values: { SystemComponent: 1 } },
    ["WOW6432Node\\" + WCV + "Uninstall\\ExampleRemote"]: { t: at("2026-03-12 23:36:00"), values: { DisplayName: "Example Remote Support", DisplayVersion: "7.4.1", Publisher: "Example Remote GmbH" } },
    ["Microsoft\\Windows Defender\\Exclusions\\Paths"]: { t: at("2026-03-12 23:33:00"), values: { "C:\\Users\\Public": 0 } },
    ["Microsoft\\Windows Defender\\Exclusions\\Extensions"]: { t: at("2026-03-12 23:33:05"), values: { "7z": 0 } },
    ["Microsoft\\Windows Defender\\Exclusions\\Processes"]: { t: at("2026-03-12 23:33:10"), values: { "rclone.exe": 0 } },
    ["Microsoft\\Windows Defender\\Real-Time Protection"]: { t: at("2025-11-02 09:20:00"), values: { DisableRealtimeMonitoring: 0 } },
    ["Policies\\Microsoft\\Windows Defender"]: { t: at("2026-03-12 23:32:00"), values: { DisableAntiSpyware: 1 } },
    ["Policies\\Microsoft\\Windows Defender\\Real-Time Protection"]: { t: at("2026-03-12 23:32:30"), values: { DisableRealtimeMonitoring: 1 } },
    [CV + "\\NetworkList\\Profiles\\" + NET]: { values: { ProfileName: "Example-Office", Description: "Example-Office", NameType: 71, Category: 1, DateCreated: M.systemTime("2025-11-02 09:30:00"), DateLastConnected: M.systemTime("2026-03-12 08:05:00") } },
    [CV + "\\NetworkList\\Signatures\\Unmanaged\\010103000F0000F0080000000F0000F0"]: { values: { ProfileGuid: NET, DefaultGatewayMac: Uint8Array.of(0, 0, 0x5e, 0, 0x53, 1), FirstNetwork: "Example-Office" } },
  };

  const U = "Software\\", EX = U + WCV + "Explorer\\", UA = EX + "UserAssist\\";
  const NTUSER = {
    ["Control Panel\\Desktop"]: { values: { WallPaper: "C:\\Windows\\web\\wallpaper\\Windows\\img0.jpg" } },
    [U + WCV + "Run"]: { t: at("2026-03-12 23:56:00"), values: { Sync: "\"C:\\Users\\j.example\\AppData\\Local\\od\\sync.exe\" /background" } },
    [U + CV + "\\Winlogon"]: { t: at("2026-03-12 23:57:00"), values: { Shell: "C:\\Users\\j.example\\AppData\\Roaming\\shell.exe" } },
    [U + WCV + "Uninstall\\ExampleChat"]: { t: at("2026-01-15 14:00:00"), values: { DisplayName: "Example Chat", DisplayVersion: "3.0" } },
    [UA + "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"]: { values: {
      [M.rot13("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\cmd.exe")]: M.userAssist({ count: 4, focus: 6, focusMs: 200000, last: at("2026-03-12 23:30:00") }),
      [M.rot13("C:\\Users\\Public\\rclone.exe")]: M.userAssist({ count: 2, last: at("2026-03-12 23:41:00") }),
      [M.rot13("Microsoft.Windows.Explorer")]: M.userAssist({ count: 0, focus: 31, focusMs: 4000000 }),
      [M.rot13("UEME_CTLSESSION")]: new Uint8Array(1612), [M.rot13("C:\\never\\used.exe")]: M.userAssist({ count: 0 }), Version: 5 } },
    [UA + "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}\\Count"]: { values: {
      [M.rot13("{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}\\Accessories\\Notepad.lnk")]: M.userAssist({ count: 1, last: at("2026-03-11 10:00:00") }) } },
    [U + "Microsoft\\Terminal Server Client\\Servers\\fs02.example.org"]: { t: at("2026-03-12 23:47:00"), values: { UsernameHint: "EXAMPLE\\administrator" } },
    [U + "Microsoft\\Terminal Server Client\\Default"]: { t: at("2026-03-12 23:47:00"), values: { MRU1: "192.0.2.15", MRU0: "fs02.example.org" } },
    [EX + "MountPoints2\\##fs02.example.org#finance"]: { t: at("2026-03-12 23:48:00") },
    [EX + "MountPoints2\\{0a1b2c3d-0000-4000-8000-00000000d001}"]: { t: at("2025-11-02 09:20:00") },
    [EX + "TypedPaths"]: { t: at("2026-03-12 23:48:30"), values: { url2: "C:\\Users\\Public", url1: "\\\\fs02.example.org\\finance" } },
    [EX + "RunMRU"]: { t: at("2026-03-12 23:49:00"), values: { a: "cmd\\1", b: "powershell -ep bypass\\1", c: "\\\\fs02.example.org\\c$\\1", MRUList: "cab" } },
    [EX + "RecentDocs"]: { t: at("2026-03-12 23:49:30"), values: { MRUListEx: M.mruList([1, 0, 2]), 0: M.recentDoc("payroll 2026.xlsx"), 1: M.recentDoc("passwords.txt"), 2: M.recentDoc("finance") } },
    [EX + "RecentDocs\\Folder"]: { t: at("2026-03-12 23:49:30"), values: { MRUListEx: M.mruList([0]), 0: M.recentDoc("finance") } },
    [EX + "WordWheelQuery"]: { t: at("2026-03-12 23:46:00"), values: { MRUListEx: M.mruList([1, 0]), 0: M.wide("password"), 1: M.wide("payroll") } },
    [U + "Microsoft\\Office\\16.0\\Word\\File MRU"]: { values: { "Max Display": 25, "Item 1": M.officeItem("C:\\Users\\j.example\\Documents\\board minutes.docx", at("2026-03-12 16:20:00")) } },
    [U + "Microsoft\\Office\\16.0\\Excel\\User MRU\\ADAL_0123456789ABCDEF\\File MRU"]: { values: {
      "Item 1": M.officeItem("\\\\fs02.example.org\\finance\\payroll 2026.xlsx", at("2026-03-12 23:51:00")), "Item 2": M.officeItem("https://example.org/sites/finance/budget.xlsx", at("2026-03-10 11:00:00")) } },
    [U + "Microsoft\\Office\\Common\\General"]: { values: { Xlstart: "XLSTART" } },
    [U + "7-Zip\\Compression"]: { t: at("2026-03-12 23:58:00"), values: { ArcHistory: ["C:\\Users\\Public\\finance.7z", "C:\\Users\\Public\\out.7z"], Level: 9 } },
    [U + "7-Zip\\FM"]: { t: at("2026-03-12 23:58:30"), values: { FolderHistory: new Uint8Array([...M.wide("C:\\Users\\Public\\"), ...M.wide("\\\\fs02.example.org\\finance\\")]) } },
    [U + "WinRAR\\ArcHistory"]: { t: at("2026-03-11 12:00:00"), values: { 1: "C:\\Users\\j.example\\Downloads\\old.rar", 0: "C:\\Users\\Public\\staged.rar" } },
    [U + "WinRAR\\DialogEditHistory\\ArcName"]: { t: at("2026-03-11 12:00:00"), values: { 0: "staged.rar" } },
    [U + "SimonTatham\\PuTTY\\Sessions\\jump%20host"]: { t: at("2026-02-20 08:00:00"), values: { HostName: "jump.example.org", UserName: "deploy", PortNumber: 22, Protocol: "ssh" } },
    [U + "SimonTatham\\PuTTY\\Sessions\\Default%20Settings"]: { t: at("2026-02-01 08:00:00"), values: { HostName: "", PortNumber: 22 } },
    [U + "SimonTatham\\PuTTY\\SshHostKeys"]: { t: at("2026-02-20 08:01:00"), values: { "ssh-ed25519@22:jump.example.org": "0x1234,0x5678", "rsa2@2222:192.0.2.40": "0x10001,0xabcdef" } },
    [U + "Martin Prikryl\\WinSCP 2\\Sessions\\deploy@files.example.org"]: { t: at("2026-03-12 23:59:30"), values: { HostName: "files.example.org", UserName: "deploy", PortNumber: 2222, Password: "A35C4A5B2F0E-NEVER-READ" } },
  };

  // The folders and files j.example went through: a USB drive, a share, and the file dialogs of two programs.
  const PAY = { name: "Payroll and pensions", created: at("2025-12-01 09:00:00"), modified: at("2026-03-02 17:30:00"), accessed: at("2026-03-12 22:10:00") };
  const book = { name: "Überweisungen März 2026.xlsx", file: true, size: 48213, modified: at("2026-03-12 16:00:00") };
  Object.assign(NTUSER, M.bag([{ items: ["Desktop", "Договоры 2026"], t: at("2026-03-05 10:00:00") }, { items: [{ name: "handover", modified: at("2026-02-28 12:00:00") }], t: at("2026-03-01 10:00:00") }], "NTUSER.DAT"), M.typedUrls([
    { url: "ftp://deploy:NEVER-READ@files.example.com/in", t: at("2026-03-12 23:20:00") }, { url: "C:\\Users\\Public", t: at("2026-03-11 09:00:00") }, { url: "http://203.0.113.20/tools" }]), {
    [EX + "ComDlg32\\OpenSavePidlMRU\\*"]: { t: at("2026-03-12 23:43:00"), values: M.newestFirst([M.shellItems(["This PC", "E:\\", PAY, "readme"]), M.shellItems(["Network", "\\\\FS01\\Finance", "Bank", book])]) },
    [EX + "ComDlg32\\OpenSavePidlMRU\\xlsx"]: { t: at("2026-03-12 23:42:00"), values: { MRUListEx: M.mruList([1, 0]), 0: M.shellItems(["Documents", { name: "budget.xlsx", file: true }]), 1: M.shellItems(["Network", "\\\\FS01\\Finance", "Bank", book]) } },
    [EX + "ComDlg32\\LastVisitedPidlMRU"]: { t: at("2026-03-12 23:43:00"), values: M.newestFirst([M.lastVisited("notepad.exe", ["This PC", "E:\\", PAY]), M.lastVisited("EXCEL.EXE", ["Network", "\\\\FS01\\Finance", "Bank"])]) } });

  const USERS = "SAM\\Domains\\Account\\Users\\";
  const SAM = {
    "SAM\\Domains\\Account": { values: { F: new Uint8Array(240).fill(7), V: M.samMachine(1111111111, 2222222222, 3333333333) } },
    [USERS + "000001F4"]: { values: { F: M.samUser({ rid: 500, off: true }), V: HASH } },
    [USERS + "000003E9"]: { values: { F: M.samUser({ rid: 1001, lastSignIn: at("2026-03-12 08:01:00"), passwordSet: at("2025-11-02 09:21:00"), lastFailed: at("2026-03-11 17:45:00"), signIns: 14 }), V: HASH } },
    [USERS + "000003EA"]: { values: { F: M.samUser({ rid: 1002, lastSignIn: at("2026-03-12 23:31:00"), passwordSet: at("2026-03-12 23:29:00"), signIns: 1 }), V: HASH, ResetData: HASH } },
    [USERS + "Names\\Administrator"]: { t: at("2025-11-02 09:14:30"), values: { "": M.samRid(500) } },
    [USERS + "Names\\j.example"]: { t: at("2025-11-02 09:20:11"), values: { "": M.samRid(1001) } },
    [USERS + "Names\\support"]: { t: at("2026-03-12 23:29:00"), values: { "": M.samRid(1002) } },
  };

  const USRCLASS = {
    "Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache": { values: { LangID: Uint8Array.of(9, 8), "C:\\Users\\Public\\rclone.exe.FriendlyAppName": "Rsync for cloud storage",
      "C:\\Users\\Public\\rclone.exe.ApplicationCompany": "https://rclone.example", "@C:\\Windows\\system32\\shell32.dll,-1234.FriendlyAppName": "Something", "C:\\Program Files\\Example Suite\\app.exe.FriendlyAppName": "Example App" } },
    ".txt": { values: { "": "txtfile" } },
    ...M.bag([{ items: ["This PC", "E:\\", { ...PAY, name: "Old backups" }], t: at("2026-03-10 11:00:00") }, { items: ["This PC", "E:\\", PAY, "2026"], t: at("2026-03-12 23:50:00") },
      { items: ["Network", "\\\\FS01\\Finance", "Bank"], t: at("2026-03-12 23:48:00") }, { items: ["This PC", "C:\\", { name: "Users", version: 8 }, { name: "Public", version: 7 }], t: at("2026-03-09 08:00:00") }]),
  };

  const FILES = "Root\\InventoryApplicationFile\\", APPS = "Root\\InventoryApplication\\";
  const AMCACHE = {
    [FILES + "rclone.exe|1a2b3c4d5e6f7a8b"]: { t: at("2026-03-12 23:42:00"), values: { LowerCaseLongPath: "c:\\users\\public\\rclone.exe", Name: "rclone.exe", Publisher: "example software ltd", Version: "1.66.0", ProductName: "rclone",
      FileId: "0000" + "0123456789abcdef0123456789abcdef01234567", Size: 58000000n, LinkDate: "03/01/2026 10:00:00", ProgramId: "0006" + "a".repeat(40) } },
    [FILES + "tool000.exe|00aa11bb22cc33dd"]: { t: at("2025-11-03 03:00:00"), values: { LowerCaseLongPath: "c:\\program files\\example suite\\tool000.exe", Name: "tool000.exe", FileId: "0000" + "f".repeat(40), Size: 1024 } },
    [FILES + "nopath"]: { values: { Name: "nothing.exe" } },
    [APPS + "0000" + "b".repeat(40)]: { t: at("2026-03-02 03:00:00"), values: { Name: "Example Archiver", Version: "2.1", Publisher: "Example Software Ltd", InstallDate: "03/01/2026 09:15:00", RootDirPath: "C:\\Program Files\\Example Archiver\\", Source: "AddRemoveProgram" } },
    [APPS + "0000" + "c".repeat(40)]: { t: at("2026-01-20 03:00:00"), values: { Name: "Example Notes", Version: "11.2", Publisher: "CN=Example", Source: "AppxPackage" } },
  };

  // More subkeys than one list holds, and a value too large for one cell.
  const MANY = { Select: { values: { Current: 1 } }, "ControlSet001\\Control\\Large": { values: { Blob: Uint8Array.from({ length: 70000 }, (unused, i) => (i * 7 + (i >> 8)) & 255), Edge: new Uint8Array(16344).fill(3), Over: new Uint8Array(16345).fill(4) } } };
  for (let i = 0; i < 1200; i++) MANY[SVC + "filler" + String(i).padStart(4, "0")] = { t: at("2025-11-02 09:00:00") + i, values: { ImagePath: M.expand(`%SystemRoot%\\System32\\filler${i}.exe`), Start: 3, Type: 0x10 } };

  const file = (folder, name, user) => ({ path: "C/" + folder.replace(/\\/g, "/") + "/" + name, folder, name, size: 0, user: user || "", created: 0, modified: 0 });
  const CONFIG = "Windows\\System32\\config";
  return {
    SYSTEM: { where: file(CONFIG, "SYSTEM"), keys: SYSTEM },
    SOFTWARE: { where: file(CONFIG, "SOFTWARE"), keys: SOFTWARE },
    "NTUSER.DAT": { where: file("Users\\j.example", "NTUSER.DAT", "j.example"), keys: NTUSER },
    SAM: { where: file(CONFIG, "SAM"), keys: SAM },
    "UsrClass.dat": { where: file("Users\\j.example\\AppData\\Local\\Microsoft\\Windows", "UsrClass.dat", "j.example"), keys: USRCLASS },
    "Amcache.hve": { where: file("Windows\\AppCompat\\Programs", "Amcache.hve"), name: "{11517B7C-E79D-4e20-961B-75A811715ADD}", keys: AMCACHE },
    BCD: { where: file("Boot", "BCD"), keys: { Description: { values: { KeyName: "BCD00000000" } }, "Objects\\{0a1b2c3d-0000-4000-8000-00000000b001}\\Elements\\12000004": { values: { Element: "Windows Boot Manager" } } } },
    OTHER: { where: file("Users\\j.example\\AppData\\Local\\Example", "settings.dat", "j.example"), keys: { "LocalState\\Ünïcode ключ\\日本語": { values: { "名前": "x", plain: 1 } }, Empty: {} } },
    MANY: { where: file(CONFIG, "SYSTEM"), keys: MANY, large: true },
  };
}

// Every key of a hive as the reader sees it: [path, last write, [[value name, type, data in hex]]].
function tree(bytes) {
  const h = R.parse(bytes), out = [];
  (function walk(k, depth) {
    out.push([k.path, k.t, [...h.values(k).values()].map((v) => [v.name, v.type, hex(h.data(v) || [])])]);
    if (depth < 40 && out.length < 100000) for (const kid of h.subkeys(k)) walk(kid, depth + 1);
  })(h.root, 0);
  return out;
}
const both = (bytes, where) => ({ read: R.read(bytes, where), tree: tree(bytes) });

// Every string in what a view gives, with the bytes of any hex in it put back together as text, to look for something in.
function said(view) {
  const all = JSON.stringify(view), lines = [];
  for (const row of view.rows || []) for (const { value } of row.more || []) lines.push(...value.split("\n").map((line) => (/^[0-9a-f]{4,}  ((?:[0-9a-f]{2} ?)+)/.exec(line) || ["", ""])[1]));
  for (const row of view.rows || []) lines.push(...row.cells.map((cell) => (/(?:[0-9a-f]{2} ){2,}[0-9a-f]{2}/.exec(cell) || [""])[0]));
  return all + Buffer.from(lines.join("").replace(/[^0-9a-f]/g, ""), "hex").toString("latin1").replace(/\0/g, "");
}
// Steps into every key of an opened hive, as a person could, and gives fn what each shows.
function walk(opened, fn, most = 5000) {
  const left = [""], seen = new Set();
  while (left.length && seen.size < most) {
    const at = left.pop();
    if (seen.has(at)) continue;
    seen.add(at);
    const view = opened.view({ at, limit: 1000 });
    fn(view, at);
    for (const one of view.branches || []) left.push(one.at);
  }
  return seen.size;
}

// A small random number maker with a seed, so a failure can be had again.
function dice(seed) { let s = seed >>> 0; return (n) => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return Math.floor(s / 4294967296 * n); }; }

function damaged(times) {
  const made = scenario(), tally = { cases: 0, nothing: 0, read: 0, refused: 0, slowest: 0, wrong: [] };
  const attempt = (label, bytes, where, whole = true) => {
    const began = process.hrtime.bigint();
    let how;
    try {
      const got = R.read(bytes, where);
      how = got === null ? "nothing" : typeof got.what === "string" && Number.isInteger(got.records) ? "read" : "odd";
      // A part that gave up was stopped by an error of the reader's own, which a damaged hive should never cause.
      if (got && (got.notes || []).some((note) => note.startsWith("Part of this hive"))) how = "a part gave up";
      if (got && (got.events || []).some((e) => !(e.t > 0) || !e.kind || !e.what || !e.from)) how = "an event with no time, kind, words or place";
      JSON.stringify(got);
      // The same hive opened to walk through: some of its keys, and a search. None of SAM's passwords may come out.
      if (whole !== false) {
        const opened = R.look(bytes, where), views = [];
        if ((opened === null) !== (got === null)) how = "opened by one and not the other";
        if (opened) { walk(opened, (view) => views.push(view), 6); for (const q of ["e", "NTHASH", "example\\s"]) views.push(opened.view({ q, sort: "value" })); }
        if (views.some((view) => typeof view.title !== "string" || !Array.isArray(view.rows) && !view.notes.length)) how = "an odd view";
        if (where.name === "SAM" && views.some((view) => said(view).includes("NTHASH-"))) how = "a password hash was shown";
      }
    }
    catch (e) { how = e && e.constructor === Error && /^[A-Z][^\n]+\.$/.test(e.message) ? "refused" : "crashed: " + String(e && e.stack || e).slice(0, 300); }
    const took = Number(process.hrtime.bigint() - began) / 1e6;
    tally.cases++;
    tally.slowest = Math.max(tally.slowest, took);
    if (how in tally) tally[how]++; else tally.wrong.push(label + ": " + how);
    if (took > 4000) tally.wrong.push(label + ": took " + Math.round(took) + " ms");
    return how;
  };
  const roll = dice(20260313);
  for (const [name, { where, keys, name: first }] of Object.entries(made)) {
    const whole = M.hive({ keys, name: first });
    // Cut short everywhere a reader might trip: in the header, at a bin's edge, in the middle of a cell.
    const cuts = [0, 1, 3, 4, 5, 36, 512, 4095, 4096, 4097, 4127, 4128, 4132, 4135, 4136, 4200, 8191, 8192, 8193, whole.length >> 1, whole.length - 4096, whole.length - 9, whole.length - 1];
    for (let i = 0; i < 40 * times; i++) cuts.push(roll(whole.length));
    for (const cut of cuts) attempt(`${name} cut to ${cut}`, whole.subarray(0, Math.max(0, cut)), where);
    if (attempt(`${name} with no first block after the header`, whole.subarray(0, 4096), where) !== "refused") tally.wrong.push(name + ": a hive with nothing in it was not refused");
    // Scrambled: some bytes changed, a stretch zeroed, a stretch filled with one byte, offsets pointed elsewhere.
    for (let i = 0; i < (name === "MANY" ? 60 : 250) * times; i++) {
      const b = whole.slice(), kind = i % 5;
      if (kind === 0) for (let n = 1 + roll(40); n > 0; n--) b[4096 + roll(b.length - 4096)] = roll(256);
      else if (kind === 1) b.fill(0, 4096 + roll(b.length - 4096), 4096 + roll(b.length - 4096));
      else if (kind === 2) b.fill(0xff, 4096 + roll(b.length - 4096), 4096 + roll(b.length - 4096));
      else if (kind === 3) for (let n = 1 + roll(30); n > 0; n--) { const o = (4096 + roll(b.length - 4100)) & ~3; new DataView(b.buffer).setUint32(o, roll(b.length) & ~7, true); }
      else for (let n = 1 + roll(12); n > 0; n--) b[roll(4096)] = roll(256);
      attempt(`${name} scrambled ${i}`, b, where);
    }
  }
  // Bytes that are not a hive at all, and noise that only starts like one.
  for (let i = 0; i < 60; i++) {
    const noise = Uint8Array.from({ length: [0, 3, 64, 4096, 5000, 70000][i % 6] + roll(300) }, () => roll(256));
    if (noise.length >= 4 && noise[0] === 0x72 && noise[1] === 0x65) noise[0] = 0;
    if (attempt(`noise ${i}`, noise, {}) !== "nothing") tally.wrong.push(`noise ${i} was taken for a hive`);
    const like = noise.slice(); like.set([0x72, 0x65, 0x67, 0x66].slice(0, like.length));
    attempt(`noise ${i} that starts like a hive`, like, {});
  }
  // Loops. Every subkey list, value list and data offset of a SYSTEM hive pointed back at the first key or at itself.
  const system = M.hive({ keys: made.SYSTEM.keys });
  for (const name of ["SYSTEM", "UsrClass.dat", "NTUSER.DAT"]) for (const target of [0x20, "self", "list"]) {
    const b = M.hive({ keys: made[name].keys }), dv = new DataView(b.buffer), first = 4096 + 0x20, list = dv.getUint32(first + 4 + 0x1c, true);
    for (let p = 4096; p < b.length; p += 4096) {
      if (dv.getUint32(p, true) !== 0x6e696268) continue;
      for (let c = p + 32; c + 8 <= b.length;) {
        const size = Math.abs(dv.getInt32(c, true)), sig = dv.getUint16(c + 4, true), to = target === "self" ? c - 4096 : target === "list" ? list : target;
        if (size < 8 || c + size > p + dv.getUint32(p + 8, true)) break;
        if (sig === 0x6b6e) { dv.setUint32(c + 4 + 0x1c, to, true); dv.setUint32(c + 4 + 0x28, to, true); dv.setUint32(c + 4 + 0x14, 0xfffffff0, true); dv.setUint32(c + 4 + 0x24, 0xfffffff0, true); }
        if (sig === 0x6b76) { dv.setUint32(c + 4 + 4, 0x7ffffff0, true); dv.setUint32(c + 4 + 8, to, true); }
        if (sig === 0x686c || sig === 0x6972) { dv.setUint16(c + 6, 0xffff, true); for (let o = c + 8; o + 4 <= c + size; o += 4) dv.setUint32(o, to, true); if (target !== 0x20) dv.setUint16(c + 4, 0x6972, true); }
        c += size;
      }
      p += dv.getUint32(p + 8, true) - 4096;
    }
    attempt(`${name} with everything pointing at ${target}`, b, made[name].where);
  }
  // The tree of folders alone, with every subkey list in it pointed back at the top of the tree.
  const TREE = "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU", loop = M.hive({ keys: made["UsrClass.dat"].keys }), lv = new DataView(loop.buffer), tops = [];
  for (let c = 4128; c + 0x60 < loop.length; c += 8) if (lv.getUint16(c + 4, true) === 0x6b6e && /^(?:BagMRU|\d)$/.test(Buffer.from(loop.subarray(c + 0x50, c + 0x50 + lv.getUint16(c + 0x4c, true))).toString("latin1"))) tops.push(c + 4);
  const whole = tops.find((c) => lv.getUint16(c + 0x48, true) === 6);
  for (const c of tops) for (const o of [0x14, 0x1c, 0x24, 0x28]) lv.setUint32(c + o, lv.getUint32(whole + o, true), true);
  attempt("a tree of folders that goes round", loop, made["UsrClass.dat"].where);
  tally.round = R.read(loop, made["UsrClass.dat"].where).counts;

  // Shell items one at a time, through both places they are read: whole, cut short, scrambled, and noise.
  const DIALOG = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\", raw = (...parts) => Uint8Array.from(parts.flatMap((p) => (typeof p === "number" ? [p] : [...p]))), zeros = (n) => new Uint8Array(n);
  const text = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0)), word = (n) => [n & 255, n >> 8, 0, 0], sites = text("files.example.com\0"), pass = text("NEVER-READ\0");
  const unusual = {
    zip: ["report", raw(0, zeros(33), M.wide("N/A"), zeros(40), word(6), word(5), M.wide("report"), M.wide("2026/"))],
    phone: ["Internal storage", raw(0, zeros(3), 5, 0x20, 0x31, 0x10, zeros(20), M.wide("Internal storage"), M.wide("{0a1b2c3d-0000-4000-8000-00000000f001}"))],
    ftp: ["files.example.com", raw(0x61, 0, 60, 0, zeros(36), word(sites.length), sites, word(7), text("deploy\0"), word(pass.length), pass)],
    panel: ["System and Security", raw(1, 0, 0x84, 0x21, 0xde, 0x39, word(5))],
    beside: ["F:\\", raw(0x1f, 0, 0x2f, 0, 0x10, 0xb7, 0xa6, 0xf5, 0x19, 0, 0x2f, text("F:\\\0"), zeros(40))],
    nothing: ["an item Trawl cannot name", raw(0x1f, 0, zeros(16).fill(0xee))],
  };
  const bagOf = (one) => M.hive({ keys: { [TREE]: { t: at("2026-03-12 23:50:00"), values: M.newestFirst([one]) } } });
  const dialogOf = (one) => M.hive({ keys: { "Control Panel": {}, [DIALOG + "OpenSavePidlMRU\\*"]: { values: M.newestFirst([one]) }, [DIALOG + "LastVisitedPidlMRU"]: { values: M.newestFirst([raw(M.wide("a.exe"), one)]) } } });
  tally.items = Object.fromEntries(Object.entries(unusual).map(([name, [want, bytes]]) => { const got = R.read(bagOf(M.shellItem(bytes))); return [name, [want, got.events[0].path, got.notes || [], JSON.stringify(got).includes("NEVER-READ")]]; }));
  const usual = ["This PC", "C:\\", "\\\\FS01", "\\\\FS01\\Finance", { name: "a longer name than eight.xlsx", file: true, modified: 1773300000, accessed: 1773300000 }, { name: "x", version: 3 }, ...Object.values(unusual).map(([, bytes]) => bytes)];
  for (const one of usual) {
    const good = M.shellItem(one);
    for (let cut = 0; cut < good.length; cut++) {
      const short = good.slice(0, cut), told = short.slice(); // cut short, with its length as it was and then put right
      if (cut > 1) { told[0] = cut & 255; told[1] = cut >> 8; }
      for (const bytes of [short, told]) { attempt(`item ${usual.indexOf(one)} cut to ${cut}`, bagOf(bytes), {}, false); attempt(`item ${usual.indexOf(one)} cut to ${cut}, in a list`, dialogOf(bytes), {}, false); }
    }
    for (let i = 0; i < 60 * times; i++) { const bytes = good.slice(); for (let n = 1 + roll(6); n > 0; n--) bytes[roll(bytes.length)] = roll(256); attempt(`item ${usual.indexOf(one)} scrambled ${i}`, i & 1 ? bagOf(bytes) : dialogOf(bytes), {}, false); }
  }
  for (let i = 0; i < 400 * times; i++) {
    const n = 3 + roll(i % 50 ? 300 : 65000), bytes = Uint8Array.from({ length: n }, () => roll(256));
    bytes[0] = n & 255; bytes[1] = n >> 8;
    if (i & 1) bytes[2] = [0x1f, 0x2f, 0x31, 0x32, 0xb1, 0x74, 0x42, 0xc3, 0x61, 0x71, 0, 1][roll(12)];
    attempt(`noise as an item ${i}`, i & 2 ? bagOf(bytes) : dialogOf(bytes), {}, false);
  }
  // The same file written in "*" and under its own ending at the same moment is told once.
  const same = M.newestFirst([M.shellItems(["Documents", { name: "a.docx", file: true }])]);
  tally.once = R.read(M.hive({ keys: { "Control Panel": {}, [DIALOG + "OpenSavePidlMRU\\*"]: { values: same }, [DIALOG + "OpenSavePidlMRU\\docx"]: { values: same } } })).events.map((e) => e.path);
  // More than is kept: 5,300 services are 5,000 events, and a value of 70,000 bytes in the older format is one cell.
  const lots = { Select: { values: { Current: 1 } } };
  for (let i = 0; i < 5300; i++) lots["ControlSet001\\Services\\s" + i] = { values: { ImagePath: "C:\\s" + i + ".exe" } };
  const kept = R.read(M.hive({ keys: lots, t: at("2026-03-01 00:00:00") }), made.SYSTEM.where);
  tally.services = [kept.events.length, kept.notes];
  const old = M.hive({ keys: made.MANY.keys, minor: 3 }), blob = R.parse(old), held = blob.raw(blob.values(blob.key("ControlSet001\\Control\\Large")), "Blob");
  tally.oldFormat = held.length === 70000 && hex(held) === hex(made.MANY.keys["ControlSet001\\Control\\Large"].values.Blob);
  // A hive that was not closed cleanly, a transaction log (the same header with another type), and one with its end missing.
  const log = system.slice();
  new DataView(log.buffer).setUint32(0x1c, 1, true);
  tally.dirty = R.read(M.hive({ keys: made.SYSTEM.keys, dirty: true }), made.SYSTEM.where).notes || [];
  tally.log = R.read(log, made.SYSTEM.where);
  tally.short = R.read(system.subarray(0, system.length - 8192), made.SYSTEM.where).notes || [];
  tally.clean = R.read(system).notes || [];
  // The layouts of older Windows: Windows 8's ShimCache, Windows 7's (which is only noted), and Windows 7's USB times.
  const SHIM = "ControlSet001\\Control\\Session Manager\\AppCompatCache", OLD = "ControlSet001\\Enum\\USBSTOR\\Disk&Ven_Example&Prod_Old&Rev_2.00\\BB99&0";
  const eight = R.read(M.hive({ keys: { Select: { values: { Current: 1 } }, [SHIM]: { values: { AppCompatCache: M.shimCache([{ path: "SYSVOL\\Windows\\System32\\cmd.exe", modified: at("2025-10-01 04:00:00") }, { path: "C:\\Users\\Public\\rclone.exe", modified: at("2026-03-12 23:38:00") }], 8) } },
    [OLD + "\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\00000064\\00000000"]: { values: { Type: 0x10, Data: M.fileTime(at("2026-02-01 12:00:00")) } } } }), made.SYSTEM.where);
  tally.eight = { programs: eight.programs.map((p) => [p.path, p.modified, p.facts[1].value]), usb: eight.events.map((e) => [e.what, e.t, e.serial]), notes: eight.notes || [] };
  tally.seven = R.read(M.hive({ keys: { Select: { values: { Current: 1 } }, [SHIM]: { values: { AppCompatCache: Uint8Array.from({ length: 400 }, (unused, i) => [0xee, 0x0f, 0xdc, 0xba][i] || 0) } } } }), made.SYSTEM.where);
  // The system account's own hive is an account's hive named DEFAULT, and a reader may be given nothing about where a file was.
  const system32 = R.read(M.hive({ keys: made["NTUSER.DAT"].keys }), { name: "DEFAULT", user: "" }), bare = R.read(M.hive({ keys: made["NTUSER.DAT"].keys }));
  tally.byName = [system32.what, system32.events[0].from.split(",")[0], system32.events[0].who, bare.what, bare.events[0].who];
  tally.slowest = Math.round(tally.slowest);
  return tally;
}

// Hives that were not closed cleanly, with their changes in the logs. The hive has five keys whose value starts at 0, and
// each set of changes makes one more of them 1, so the steps that are 1 say which sets were put back.
function logs(folder) {
  const moments = [0, 1, 2, 3, 4, 5].map((n) => M.hive({ keys: Object.fromEntries([1, 2, 3, 4, 5].map((i) => ["Step" + i, { values: { big: new Uint8Array(5000).fill(i <= n ? 1 : 0) } }])) }));
  // A copy with other numbers in its header, and the sum that ends the header put right again.
  const header = (b, changes) => {
    const out = b.slice(), dv = new DataView(out.buffer);
    let sum = 0;
    for (const [o, v] of changes) dv.setUint32(o, v, true);
    for (let o = 0; o < 508; o += 4) sum ^= dv.getUint32(o, true);
    dv.setUint32(508, sum >>> 0, true);
    return out;
  };
  // Where a set of changes starts in a log.
  const start = (log, n) => { let o = 512; for (; n > 1; n--) o += new DataView(log.buffer).getUint32(o + 4, true); return o; };
  const poke = (b, o) => { const out = b.slice(); out[o < 0 ? out.length + o : o] ^= 1; return out; };
  const none = new Uint8Array(0), good = M.behind(moments, { split: 2 }), [one, two] = good.logs, hive = good.bytes, single = M.behind(moments), old = M.behind(moments, { old: true }), [dirt] = old.logs;
  const cases = {
    "both logs": [hive, [one, two]], "older sets in LOG2": [hive, M.behind(moments, { split: 2, swap: true }).logs], "one log": [single.bytes, single.logs],
    "a log this far ahead": [hive, M.behind(moments, { first: 900, split: 2 }).logs],
    "third set damaged": [single.bytes, [poke(single.logs[0], start(single.logs[0], 3) + 100), none]],
    "a number left out": [hive, M.behind(moments, { numbers: [41, 42, 44, 45, 46] }).logs], "a number left out between the logs": [hive, M.behind(moments, { numbers: [41, 42, 44, 45, 46], split: 2 }).logs],
    "first log damaged": [hive, [poke(one, 600), two]], "second log damaged": [hive, [one, poke(two, 600)]], "first set in the hive already": [hive, M.behind(moments, { first: 38, split: 2 }).logs],
    "older logs": [hive, M.behind(moments, { first: 10, split: 2 }).logs], "a log from an earlier day": [hive, [header(M.behind(moments, { first: 38, split: 2 }).logs[0], [[12, 9]]), M.behind(moments, { first: 38, split: 2 }).logs[1]]], "another hive's logs": [hive, [one, two].map((log) => header(log, [[12, 9]]))], "no logs": [hive, []], "empty logs": [hive, [none, none]], "logs of zeros": [hive, [new Uint8Array(8192), new Uint8Array(8192)]],
    "damaged header": [poke(hive, 0x24), [one, two]], "closed cleanly": [moments[0], [one, two]],
    "older kind": [old.bytes, [dirt, none]], "older kind, two logs": [old.bytes, [M.behind(moments.slice(0, 3), { old: true }).logs[0], header(dirt, [[4, 42], [8, 42]])]], "older kind, half written": [old.bytes, [header(dirt, [[8, 40]]), none]],
    "older kind, another time": [old.bytes, [header(dirt, [[12, 9]]), none]], "older kind, cut short": [old.bytes, [dirt.slice(0, 9000), none]],
  };
  const out = { cases: {}, wrong: [] };
  fs.mkdirSync(folder, { recursive: true });
  Object.entries(cases).forEach(([name, [bytes, given]], i) => {
    const before = [bytes, ...given].map(hex).join(), where = { name: "TEST", logs: given }, got = R.read(bytes, where), top = R.look(bytes, where).view({}), h = R.parse(R.replay(bytes, given).bytes);
    const steps = [1, 2, 3, 4, 5].filter((n) => h.raw(h.values(h.key("Step" + n)), "big").every((c) => c === 1)).join("");
    const shown = [1, 2, 3, 4, 5].filter((n) => R.look(bytes, where).view({ at: "Step" + n }).rows[0].cells[2].startsWith("01 01")).join("");
    if (shown !== steps) out.wrong.push(name + ": read and look differ");
    if ([bytes, ...given].map(hex).join() !== before) out.wrong.push(name + ": the bytes given were changed");
    if (JSON.stringify(got.notes) !== JSON.stringify(top.notes.slice(0, -1).length ? top.notes.slice(0, -1) : undefined) && got.notes) out.wrong.push(name + ": the notes differ");
    out.cases[name] = { file: "h" + i, steps, notes: top.notes.slice(0, -1) };
    fs.writeFileSync(path.join(folder, "h" + i), bytes);
    given.forEach((log, n) => fs.writeFileSync(path.join(folder, "h" + i + ".LOG" + (n + 1)), log));
  });
  // The made-up machine: a service set up after its SYSTEM hive was last written is only in the log.
  const { where, keys } = scenario().SYSTEM, late = { ...keys, "ControlSet001\\Services\\Late": { t: at("2026-03-13 00:30:00"), values: { ImagePath: "C:\\ProgramData\\late.exe", Start: 2, Type: 16 } } };
  const real = M.behind([M.hive({ keys }), M.hive({ keys: late })]), whole = R.read(M.hive({ keys: late }), where), names = (got) => got.events.filter((e) => e.kind === "service").map((e) => e.from.split("\\").pop());
  const after = R.read(real.bytes, { ...where, logs: real.logs });
  out.late = { without: names(R.read(real.bytes, where)), with: names(after), same: JSON.stringify({ ...after, notes: undefined }) === JSON.stringify({ ...whole, notes: undefined }), notes: after.notes };
  // Scrambled logs: the hive is always read, with or without what they hold.
  const roll = dice(20261224);
  out.scrambled = 0;
  for (let i = 0; i < 600; i++) {
    const [bytes, given] = [good, single, old][i % 3] === good ? [hive, [one, two]] : i % 3 === 1 ? [single.bytes, single.logs] : [old.bytes, old.logs];
    const odd = given.map((log) => { let b = log.slice(0, i % 5 === 4 ? roll(log.length) : log.length); for (let n = 1 + roll(8); n > 0 && b.length > 600; n--) b[roll(i % 2 ? 700 : b.length)] = roll(256); if (i % 7 === 3 && b.length > 512) b = header(b, [[0x28, roll(2) ? roll(4294967295) : 4096 * roll(2000)]]); return b; });
    try { const got = R.read(bytes, { logs: odd }); if (!got || !got.what) out.wrong.push("scrambled " + i); out.scrambled++; } catch (e) { out.wrong.push(`scrambled ${i}: ${e && e.stack}`.slice(0, 300)); }
  }
  return out;
}

// A hive opened to walk through: what a person sees at each step, and that nothing secret is among it.
function look() {
  const made = scenario(), out = {}, open = (name, more) => R.look(M.hive({ keys: { ...made[name].keys, ...more }, name: made[name].name }), made[name].where);
  const NEVER = "NEVER-READ", CV = "Software\\Microsoft\\Windows\\CurrentVersion\\", S = "Software\\Example\\";
  const kinds = { [S + "Kinds"]: { t: at("2026-03-12 12:00:00"), values: { text: "plain text", list: ["one", "two"], number: 3390, minus: 0xffffffc4, big: 12345678901234567890n, when: M.fileTime(at("2026-03-12 23:40:00")), whenBig: BigInt(at("2026-03-12 23:40:00") + 11644473600) * 10000000n,
    InstallDate: at("2025-11-02 09:14:07"), bytes: Uint8Array.from({ length: 5000 }, (unused, i) => i & 255), named: M.wide("payroll 2026.xlsx"), empty: "", nothing: new Uint8Array(0), long: "x".repeat(9000), tail: { type: 1, data: M.wide("seen\0kept out of sight") }, "": "the default", "\0odd": "starts with a zero" } } };
  const secrets = { [S + "Settings"]: { values: { DefaultPassword: NEVER, passwd: M.wide(NEVER), api_key: NEVER, "Private Key": NEVER, AccessToken: [NEVER], clientSecret: NEVER, UserPwd: 5, ProductKey: NEVER,
      url: `ftp://deploy:${NEVER}@files.example.com/in`, command: `C:\\Tools\\tool.exe --password ${NEVER} --fast`, use: `net use Z: \\\\FS01\\Finance ${NEVER} /user:example\\bob`, use2: `net use \\\\FS01\\Finance /user:bob ${NEVER}`, add: `net user support ${NEVER} /add`,
      exec: `psexec \\\\FS01 -u admin -p ${NEVER} cmd`, connect: `Server=FS01;Uid=sa;Pwd=${NEVER};`, inBytes: M.wide(`http://a:${NEVER}@example.com/`), assembly: "Example, PublicKeyToken=0123456789abcdef" } },
    [S + "Passwords"]: { values: { FS01: NEVER, count: 2 } }, [S + "Services\\SNMP\\Parameters\\ValidCommunities"]: { values: { [NEVER]: 4 } }, "Software\\RealVNC\\WinVNC4": { values: { Password: M.wide(NEVER) } },
    ...M.bag([{ items: ["Network", Uint8Array.from([0x61, 0, 60, 0, ...new Uint8Array(36), 18, 0, 0, 0, ...Buffer.from("files.example.com\0"), 7, 0, 0, 0, ...Buffer.from("deploy\0"), 11, 0, 0, 0, ...Buffer.from(NEVER + "\0")])], t: 1773300000 }], "NTUSER.DAT") };
  const user = open("NTUSER.DAT", { ...kinds, ...secrets, [CV + "Explorer\\RunMRU"]: { t: 1773300000, values: { MRUList: "a", a: `cmd /c net user x ${NEVER} /add\\1` } } });
  out.top = user.view({});
  out.same = JSON.stringify(user.view()) === JSON.stringify(out.top);
  out.kinds = user.view({ at: S + "Kinds" });
  out.kindsByName = user.view({ at: S + "Kinds", sort: "name", desc: false }).rows.map((row) => row.cells[0]);
  out.kindsPage = user.view({ at: S + "Kinds", sort: "name", desc: true, offset: 2, limit: 3 });
  out.kindsText = user.view({ at: S + "Kinds", filters: { type: ["REG_SZ"] } });
  out.secrets = user.view({ at: S + "Settings" }).rows.map((row) => [row.cells[0], row.cells[2]]);
  out.communities = user.view({ at: S + "Services\\SNMP\\Parameters\\ValidCommunities" }).rows[0].cells;
  out.assist = user.view({ at: CV + "Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count" });
  out.lost = user.view({ at: CV + "Run\\Nowhere\\Else" });
  out.small = user.view({ at: CV.toLowerCase() + "run" }).at;
  // A search says where it was found, and starts from the key that is open.
  out.found = user.view({ q: "rclone" });
  out.foundUnder = user.view({ q: "RCLONE", at: CV + "Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}" });
  out.foundPath = user.view({ q: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" }).rows.map((row) => row.at);
  out.foundNone = user.view({ q: "nowhere at all" });
  out.foundKeys = user.view({ q: "payroll", filters: { in: ["name"] } }).rows.length;
  // Nothing hidden can be seen by stepping into every key, or found by looking for it.
  let leaks = [], keys = 0;
  const check = (name, opened) => { keys += walk(opened, (view, at) => { if (said(view).includes(NEVER) || said(view).includes("NTHASH")) leaks.push(name + ": " + at); }); for (const q of [NEVER, "never-read", "NTHASH", "EVER-R"]) { const view = opened.view({ q }); if (view.total) leaks.push(`${name}: ${q} was found`); } };
  check("NTUSER.DAT", user);
  check("SAM", open("SAM", { "SAM\\Domains\\Account": { values: { V: made.SAM.keys["SAM\\Domains\\Account"].values.V, F: M.wide(NEVER) } }, "SAM\\Domains\\Account\\Users\\000003E9": { values: { ...made.SAM.keys["SAM\\Domains\\Account\\Users\\000003E9"].values, ResetData: NEVER, UserPasswordHint: M.wide(NEVER) } } }));
  const policy = { "Policy\\Secrets\\DefaultPassword\\CurrVal": { values: { "": M.wide(NEVER) } }, "Policy\\PolAdtEv": { values: { "": NEVER } } };
  for (const name of ["SECURITY", "copy.hiv", ""]) check("SECURITY", R.look(M.hive({ keys: policy }), { name }));
  out.security = R.look(M.hive({ keys: policy }), { name: "x" }).view({ at: "Policy", q: "Secrets" });
  out.leaks = leaks;
  out.keys = keys;
  const sam = open("SAM");
  out.sam = { top: sam.view({}).branches.map((one) => one.name), names: sam.view({ at: "SAM\\Domains\\Account\\Users\\Names\\j.example" }).rows, user: sam.view({ at: "SAM\\Domains\\Account\\Users\\000003E9" }) };
  // Every hive has its places to start, and only the ones that are there. The machine's own hives by the current control set.
  out.places = Object.fromEntries(["SYSTEM", "SOFTWARE", "NTUSER.DAT", "UsrClass.dat", "Amcache.hve", "SAM", "BCD", "OTHER"].map((name) => [name, open(name).view({}).branches.filter((one) => one.group === "Good places to look").map((one) => [one.name, one.at])]));
  out.titles = Object.fromEntries(["SYSTEM", "UsrClass.dat", "BCD", "OTHER"].map((name) => [name, open(name).view({}).title]));
  const system = open("SYSTEM");
  out.service = system.view({ at: "ControlSet001\\Services" }).branches.find((one) => one.name === "ExampleBackup");
  out.current = system.view({ q: "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\PSEXE" }).rows.map((row) => row.at);
  out.bam = system.view({ at: "ControlSet001\\Services\\bam\\State\\UserSettings\\" + SID + "-1001" }).rows[0];
  // A UsrClass.dat with a stray Software key is still that, and is read as that.
  const stray = M.hive({ keys: { ...made["UsrClass.dat"].keys, "Software\\Microsoft\\Example": {} } });
  out.stray = [R.look(stray, {}).view({}).title, R.read(stray, made["UsrClass.dat"].where).events.length];
  // The Amcache of the newest Windows has no folders in it, and often only a name, cut short after 16 characters, and a SHA-1.
  const seen = (entries) => { const got = R.read(M.hive({ keys: Object.fromEntries(Object.entries(entries).map(([name, values]) => ["Root\\InventoryApplicationFile\\" + name, { t: at("2026-03-12 23:42:00"), values: { ProgramId: "0006" + "a".repeat(40), ...values } }])) }), made["Amcache.hve"].where); return { programs: got.programs, notes: got.notes }; };
  const sha = (ch) => "0000" + ch.repeat(40);
  out.bare = seen({ "rclone.exe|1a2b3c4d5e6f7a8b": { FileId: sha("b") }, "examplebackupsvc|1a2b3c4d5e6f7a8c": { FileId: sha("c") }, "exampletool1.exe|a2b3c4d5e6f7a8d": { FileId: sha("d") }, "example.sys|1a2b3c4d5e6f7a8e": { FileId: "" },
    "examplebackupage|1a2b3c4d5e6f7a8f": { FileId: sha("e"), Name: "ExampleBackupAgent.exe", Publisher: "example software ltd", Version: "4.2", Size: 2048 }, "tool000.exe|1a2b3c4d5e6f7a90": { FileId: sha("f"), LowerCaseLongPath: "c:\\tools\\tool000.exe" }, "no name here": { FileId: sha("a") } });
  out.oneBare = seen({ "rclone.exe|1a2b3c4d5e6f7a8b": { FileId: sha("b") } }).notes;
  // More keys than are listed, and more matches than are kept.
  const wide = {};
  for (let i = 0; i < 6200; i++) wide["Root\\Item" + String(i).padStart(4, "0")] = { values: i < 100 ? { n: i } : {} };
  const large = R.look(M.hive({ keys: wide }), { name: "large.dat" }), at2300 = large.view({ at: "Root" }), all = large.view({ q: "item", at: "Root" });
  out.large = { listed: at2300.branches.length, notes: at2300.notes, found: large.view({ q: "Item6199" }).rows.map((row) => row.at), all: [all.total, all.rows.length, all.notes], page: large.view({ q: "item", at: "Root", offset: 4998, limit: 50 }).rows.map((row) => row.cells[2]) };
  // A search that takes too long stops, and says so: here the clock runs five seconds each time it is read.
  const now = Date.now;
  let clock = 0;
  Date.now = () => (clock += 5000);
  try { out.slow = large.view({ q: "nothing here" }).notes; } finally { Date.now = now; }
  out.log = R.look(M.behind([M.hive({ keys: { a: {} } }), M.hive({ keys: { b: {} } })]).logs[0], {}).view({});
  out.nothing = R.look(new Uint8Array(5000), {});
  return out;
}

let out;
if (what === "make") {
  const times = rest[1] ? JSON.parse(fs.readFileSync(rest[1], "utf8")) : {};
  out = { hives: {}, spec: {} };
  fs.mkdirSync(rest[0], { recursive: true });
  for (const [name, { where, keys, name: first, large }] of Object.entries(scenario())) {
    // With times given, every key takes the time it has there (a hive Windows wrote, whose times Windows chose).
    const given = times[name], all = given ? { ...keys } : keys;
    for (const [key, t] of Object.entries(given || {})) if (key) all[key] = { ...all[key], t };
    const bytes = M.hive({ keys: all, name: first, ...(given ? { t: given[""] } : {}) });
    fs.writeFileSync(path.join(rest[0], name), bytes);
    out.hives[name] = both(bytes, where);
    // The same keys with each value as its type and bytes, for writing the hive some other way.
    out.spec[name] = { first: first || "ROOT", large: !!large, keys: Object.fromEntries(Object.entries(keys).map(([key, k]) =>
      [key, { t: k.t || 0, values: Object.entries(k.values || {}).map(([called, v]) => { const d = R.parse(M.hive({ keys: { k: { values: { v } } } })); const one = d.values(d.key("k")).get("v"); return [called, one.type, hex(d.data(one))]; }) }])) };
  }
} else if (what === "read") {
  const made = scenario();
  out = {};
  for (const pair of rest) { const cut = pair.indexOf("="), name = pair.slice(0, cut); out[name] = both(new Uint8Array(fs.readFileSync(pair.slice(cut + 1))), made[name].where); }
} else if (what === "damaged") out = damaged(+rest[0] || 1);
else if (what === "logs") out = logs(rest[0]);
else if (what === "look") out = look();
else { console.error("Say make, read, damaged, logs or look."); process.exit(1); }
process.stdout.write(JSON.stringify(out));
