// Runs docs/evidence/registry.js in Node on made-up registry hives and prints what it read, as JSON.
// tests/test_evidence_registry.py reads it. Every name, account and address here is made up.
// Usage: node evidence_registry.js <repo> make <folder> [times.json]   write the made-up hives; times.json gives every key its time
//        node evidence_registry.js <repo> read <hive>=<file> ...       read hives on disk, as if they were the made-up ones
//        node evidence_registry.js <repo> damaged [times]              cut short, scrambled and looping hives: nothing may hang or crash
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
const look = (bytes, where) => ({ read: R.read(bytes, where), tree: tree(bytes) });

// A small random number maker with a seed, so a failure can be had again.
function dice(seed) { let s = seed >>> 0; return (n) => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return Math.floor(s / 4294967296 * n); }; }

function damaged(times) {
  const made = scenario(), tally = { cases: 0, nothing: 0, read: 0, refused: 0, slowest: 0, wrong: [] };
  const attempt = (label, bytes, where) => {
    const began = process.hrtime.bigint();
    let how;
    try {
      const got = R.read(bytes, where);
      how = got === null ? "nothing" : typeof got.what === "string" && Number.isInteger(got.records) ? "read" : "odd";
      // A part that gave up was stopped by an error of the reader's own, which a damaged hive should never cause.
      if (got && (got.notes || []).some((note) => note.startsWith("Part of this hive"))) how = "a part gave up";
      if (got && (got.events || []).some((e) => !(e.t > 0) || !e.kind || !e.what || !e.from)) how = "an event with no time, kind, words or place";
      JSON.stringify(got);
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
      for (const bytes of [short, told]) { attempt(`item ${usual.indexOf(one)} cut to ${cut}`, bagOf(bytes), {}); attempt(`item ${usual.indexOf(one)} cut to ${cut}, in a list`, dialogOf(bytes), {}); }
    }
    for (let i = 0; i < 60 * times; i++) { const bytes = good.slice(); for (let n = 1 + roll(6); n > 0; n--) bytes[roll(bytes.length)] = roll(256); attempt(`item ${usual.indexOf(one)} scrambled ${i}`, i & 1 ? bagOf(bytes) : dialogOf(bytes), {}); }
  }
  for (let i = 0; i < 400 * times; i++) {
    const n = 3 + roll(i % 50 ? 300 : 65000), bytes = Uint8Array.from({ length: n }, () => roll(256));
    bytes[0] = n & 255; bytes[1] = n >> 8;
    if (i & 1) bytes[2] = [0x1f, 0x2f, 0x31, 0x32, 0xb1, 0x74, 0x42, 0xc3, 0x61, 0x71, 0, 1][roll(12)];
    attempt(`noise as an item ${i}`, i & 2 ? bagOf(bytes) : dialogOf(bytes), {});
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
    out.hives[name] = look(bytes, where);
    // The same keys with each value as its type and bytes, for writing the hive some other way.
    out.spec[name] = { first: first || "ROOT", large: !!large, keys: Object.fromEntries(Object.entries(keys).map(([key, k]) =>
      [key, { t: k.t || 0, values: Object.entries(k.values || {}).map(([called, v]) => { const d = R.parse(M.hive({ keys: { k: { values: { v } } } })); const one = d.values(d.key("k")).get("v"); return [called, one.type, hex(d.data(one))]; }) }])) };
  }
} else if (what === "read") {
  const made = scenario();
  out = {};
  for (const pair of rest) { const cut = pair.indexOf("="), name = pair.slice(0, cut); out[name] = look(new Uint8Array(fs.readFileSync(pair.slice(cut + 1))), made[name].where); }
} else if (what === "damaged") out = damaged(+rest[0] || 1);
else { console.error("Say make, read or damaged."); process.exit(1); }
process.stdout.write(JSON.stringify(out));
