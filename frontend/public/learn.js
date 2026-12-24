(function (root) {
  "use strict";
  // For each kind of record: plain words for the "?" card, and `more`, places to read about it and the tools that
  // open it, as [label, address]. Every address was opened and checked when it was added, but for KAPE's, whose site
  // turns automated checks away.
  root.TRAWL_LEARN = {
    collection: {
      name: "Triage collection",
      what: "A triage collection is a bundle of the most useful files copied from a Windows machine by a tool such as KAPE, CyLR or Velociraptor.",
      why: "It answers what was on the machine at the time of collection, without waiting for a copy of the whole drive. You can start work within minutes.",
      cannot: "It only holds what the tool was told to collect. If something is missing here, it may still be on the machine.",
      where: "Wherever the person collecting saved it, often as a zip file",
      look: "Open the zip and browse the folders yourself, or read the tool's own log. Check the machine name, when the collection ran and whether any files failed to copy.",
      more: [["KAPE", "https://www.kroll.com/en/services/cyber/incident-response-recovery/kroll-artifact-parser-and-extractor-kape"], ["CyLR", "https://github.com/orlikoski/CyLR"], ["Velociraptor", "https://docs.velociraptor.app/"]]
    },
    mft: {
      name: "File list ($MFT)",
      what: "The $MFT is the drive's own list of every file and folder on it, with names, sizes and times.",
      why: "It shows what files exist and where, even when you do not have the files themselves. It can also still describe some deleted files.",
      cannot: "A deleted file's entry can be reused at any time, so its absence proves little. It does not say who created or opened a file.",
      where: "C:\\$MFT",
      look: "Parse it with Eric Zimmerman's MFTECmd and open the result in Timeline Explorer. First filter on the folder and time you care about.",
      more: [["MFTECmd", "https://github.com/EricZimmerman/MFTECmd"], ["Timeline Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["The NTFS format", "https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20(NTFS).asciidoc"]]
    },
    timestamps: {
      name: "File timestamps",
      what: "Each file has a created, modified, accessed and record changed time, and the $MFT usually holds two sets of them.",
      why: "They help you work out when a file arrived and when it changed. Comparing the two sets can expose a time that someone has faked.",
      cannot: "Programs can set the visible set to any value, and a copied file gets a new created time but keeps its old modified time. Accessed times are often not kept up to date.",
      where: "Inside C:\\$MFT, in the $STANDARD_INFORMATION and $FILE_NAME parts of each entry",
      look: "Run MFTECmd and compare the columns ending 0x10 (the set you normally see) with those ending 0x30 (the file name set). First check for a created time that is earlier in 0x10 than in 0x30.",
      more: [["MFTECmd", "https://github.com/EricZimmerman/MFTECmd"], ["The NTFS format", "https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20(NTFS).asciidoc"]]
    },
    journal: {
      name: "Change journal ($J)",
      what: "The change journal, called $J, is a running record that Windows keeps of files being created, renamed, changed and deleted.",
      why: "It shows what happened to a file over time, including files that no longer exist. It can reveal a rename or deletion that nothing else recorded.",
      cannot: "It has a size limit, so old entries are thrown away, sometimes within days on a busy machine. It does not record what changed inside a file or who did it.",
      where: "C:\\$Extend\\$UsnJrnl:$J",
      look: "Parse it with MFTECmd and search Timeline Explorer for the file name. Check the oldest entry first, so you know how far back it goes.",
      more: [["MFTECmd", "https://github.com/EricZimmerman/MFTECmd"], ["Change journals, by Microsoft", "https://learn.microsoft.com/en-us/windows/win32/fileio/change-journals"]]
    },
    prefetch: {
      name: "Prefetch",
      what: "Prefetch files are small notes Windows makes to help programs start faster.",
      why: "They show that a program ran, how many times and when it last ran. Windows 8 and later keep up to eight recent run times.",
      cannot: "Prefetch is usually off on Windows Server, and old files are removed to make room. It does not say who ran the program.",
      where: "C:\\Windows\\Prefetch\\*.pf",
      look: "Parse the folder with Eric Zimmerman's PECmd. First check the run times and the folder the program ran from.",
      more: [["PECmd", "https://github.com/EricZimmerman/PECmd"], ["Prefetch, on ForensicsWiki", "https://forensics.wiki/prefetch/"], ["The Prefetch format", "https://github.com/libyal/libscca/blob/main/documentation/Windows%20Prefetch%20File%20(PF)%20format.asciidoc"]]
    },
    bin: {
      name: "Recycle Bin records",
      what: "When a file goes to the Recycle Bin, Windows stores its contents in a $R file and its details in a matching $I file.",
      why: "The $I file gives the original path, size and time of deletion. The folder it sits in shows which account's bin it went to.",
      cannot: "Deleting with Shift and Delete, or from a command line, normally skips the bin. An emptied bin may leave nothing here.",
      where: "C:\\$Recycle.Bin\\<user SID>\\",
      look: "Read the $I files with Eric Zimmerman's RBCmd. First check the original path, then see whether the matching $R file is still there.",
      more: [["RBCmd", "https://github.com/EricZimmerman/RBCmd"]]
    },
    registry: {
      name: "Registry hives",
      what: "The registry is where Windows and programs keep their settings, saved on disk in files called hives.",
      why: "It records how the machine was set up and much of what users did on it. Each key (a kind of folder) also has a time it was last written.",
      cannot: "The last write time covers the whole key, not one value inside it. Recent changes may still sit in separate .LOG files beside the hive.",
      where: "C:\\Windows\\System32\\config\\ and C:\\Users\\<name>\\NTUSER.DAT",
      look: "Open a hive in Eric Zimmerman's Registry Explorer. Say yes to replaying the .LOG files if it asks, so you see the latest changes.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["RECmd", "https://github.com/EricZimmerman/RECmd"], ["The registry, on ForensicsWiki", "https://forensics.wiki/windows_registry/"], ["The registry file format", "https://github.com/libyal/libregf/blob/main/documentation/Windows%20NT%20Registry%20File%20(REGF)%20format.asciidoc"]]
    },
    services: {
      name: "Windows services",
      what: "Services are programs that Windows runs in the background, often with no one signed in, and they are listed in the SYSTEM hive.",
      why: "Intruders add or change services to keep access or to run with high rights. The list shows what each one runs and how it starts.",
      cannot: "It does not prove a service ever ran. The key's last write time may not be when the service was installed.",
      where: "HKLM\\SYSTEM\\CurrentControlSet\\Services (named ControlSet001 or similar in a saved hive)",
      look: "Open the SYSTEM hive in Registry Explorer and go to Services. First check for an ImagePath (the program it runs) in an unusual folder.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["RECmd", "https://github.com/EricZimmerman/RECmd"]]
    },
    autostart: {
      name: "Autostart entries",
      what: "These are settings that make a program start by itself, such as the Run keys and the Startup folders.",
      why: "They show what will come back after a restart or sign-in, which is how many intruders stay on a machine.",
      cannot: "There are many other places to hide an autostart, so a clean Run key does not mean a clean machine. An entry does not prove the program ran.",
      where: "HKLM and HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
      look: "Use Registry Explorer or RECmd to read the Run and RunOnce keys for the machine and each user. First check for programs in AppData, Temp or Public folders.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["RECmd", "https://github.com/EricZimmerman/RECmd"]]
    },
    usb: {
      name: "USB storage history",
      what: "Windows keeps a record in the registry, called USBSTOR, of USB storage devices that have been plugged in.",
      why: "It shows which drives have been connected, often with a serial number you can match to a real device.",
      cannot: "It does not show what was copied to or from the drive. Phones and some newer drives may not appear here.",
      where: "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR",
      look: "Open the SYSTEM hive in Registry Explorer and go to USBSTOR. Note each serial number, then search for it in C:\\Windows\\INF\\setupapi.dev.log to find when it was first set up.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["SetupAPI text logs, by Microsoft", "https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-text-logs"]]
    },
    userassist: {
      name: "UserAssist",
      what: "UserAssist is a per-user registry record of programs started through the Windows desktop, such as from the Start menu or by double clicking.",
      why: "It ties a program to a particular account, with a run count and last run time.",
      cannot: "It generally misses programs run from a command line, by services or by scheduled tasks. The counts are not always exact.",
      where: "NTUSER.DAT under Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
      look: "Open the user's NTUSER.DAT in Registry Explorer, which decodes the scrambled names for you. First sort by last run time.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"]]
    },
    bam: {
      name: "BAM",
      what: "The Background Activity Moderator is a part of Windows 10 and later that notes when each user's programs last ran.",
      why: "It gives a program's full path, the account's ID and a last run time in one place.",
      cannot: "It only keeps recent entries and only the last run of each. It can miss programs run from USB drives or network shares.",
      where: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
      look: "Open the SYSTEM hive in Registry Explorer and find the bam key. First match each SID (account ID number) to a user name.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["RECmd", "https://github.com/EricZimmerman/RECmd"]]
    },
    shimcache: {
      name: "ShimCache",
      what: "ShimCache, also called AppCompatCache, is a list Windows keeps to check whether programs need help running on this version.",
      why: "It can show that a program file was present at a certain path, even after the file has been deleted.",
      cannot: "It does not prove a program ran, and the time shown is when the file was last modified. New entries are normally saved to disk only at shutdown or restart.",
      where: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
      look: "Parse the SYSTEM hive with Eric Zimmerman's AppCompatCacheParser. First search for odd folders and file names, and do not read the time as a run time.",
      more: [["AppCompatCacheParser", "https://github.com/EricZimmerman/AppCompatCacheParser"]]
    },
    amcache: {
      name: "Amcache",
      what: "Amcache is a registry file where Windows keeps an inventory of programs and drivers it has come across.",
      why: "It often holds a file's SHA1 hash (a digital fingerprint), so you can identify a program even after it has gone.",
      cannot: "An entry on its own does not prove the program ran. For very large files the hash covers only the first part, so it may not match.",
      where: "C:\\Windows\\AppCompat\\Programs\\Amcache.hve",
      look: "Parse it with Eric Zimmerman's AmcacheParser. First check unfamiliar programs, then search for their hashes in a threat intelligence service.",
      more: [["AmcacheParser", "https://github.com/EricZimmerman/AmcacheParser"]]
    },
    mru: {
      name: "Recent item lists",
      what: "Windows and Office keep lists of things a person recently typed or opened, often called MRU (most recently used) lists.",
      why: "They show what a particular user typed into the Run box or address bar, and which documents they opened.",
      cannot: "Most entries have no time of their own, and the key's last write time usually only helps with the newest one. Lists are short and can be cleared.",
      where: "NTUSER.DAT: RunMRU, TypedPaths and RecentDocs under Explorer, and the Office keys",
      look: "Open the user's NTUSER.DAT in Registry Explorer. First read RunMRU and TypedPaths for commands and network paths.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["RECmd", "https://github.com/EricZimmerman/RECmd"]]
    },
    "rdp-out": {
      name: "Outbound RDP history",
      what: "The Terminal Server Client keys record machines that a user connected to from this one with Remote Desktop.",
      why: "They show where someone went next, which helps you trace movement across a network.",
      cannot: "They only cover the built-in Windows client and do not give a full history of each visit. A user can delete the entries.",
      where: "NTUSER.DAT under Software\\Microsoft\\Terminal Server Client",
      look: "Open each user's NTUSER.DAT in Registry Explorer and read the Servers and Default keys. First check for machines this user has no reason to visit.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"]]
    },
    shares: {
      name: "Network share history",
      what: "The MountPoints2 key records drives and network shares (folders on other computers) that a user has connected to.",
      why: "It shows which shared folders a particular account reached from this machine.",
      cannot: "It does not show which files were opened or copied there. Its times can be updated for reasons other than first use.",
      where: "NTUSER.DAT under Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2",
      look: "Open the user's NTUSER.DAT in Registry Explorer and look for names starting with ##. First check for admin shares such as C$.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"]]
    },
    accounts: {
      name: "Local accounts",
      what: "The SAM hive holds the list of user accounts that exist on this machine itself.",
      why: "It shows accounts that may have been added for later access, with details such as last sign-in and password change times.",
      cannot: "It does not list domain accounts (ones managed by a central server). A deleted account will not appear in the current list.",
      where: "C:\\Windows\\System32\\config\\SAM",
      look: "Open the SAM hive in Registry Explorer and go to the Users key. First check for new or unfamiliar names, then see who is in the Administrators group.",
      more: [["Registry Explorer (on the tools page)", "https://ericzimmerman.github.io/"]]
    },
    logs: {
      name: "Event logs",
      what: "Event logs are Windows' diary of things that happen, such as sign-ins, errors and new services.",
      why: "They give a time and details for each event, often including the account involved.",
      cannot: "Logs have a size limit, so new events push out old ones, and they can be cleared. Many useful events are only recorded if auditing is turned on.",
      where: "C:\\Windows\\System32\\winevt\\Logs\\*.evtx",
      look: "Open a log in Windows' Event Viewer, or parse the folder with Eric Zimmerman's EvtxECmd. First check the oldest and newest event, so you know the period covered.",
      more: [["EvtxECmd", "https://github.com/EricZimmerman/evtx"], ["Event logs, on ForensicsWiki", "https://forensics.wiki/windows_xml_event_log_%28evtx%29/"], ["The event log format", "https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20(EVTX).asciidoc"]]
    },
    logon: {
      name: "Sign-in events",
      what: "Event 4624 records a successful sign-in and 4625 a failed one, each with a type number saying how it happened.",
      why: "They show which account signed in, when, and often from where. Type 2 is at the keyboard, 3 over the network and 10 through Remote Desktop.",
      cannot: "Most are routine activity by Windows itself, so a large count means little on its own. The source address is sometimes blank.",
      where: "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
      look: "Filter for 4624 and 4625 in Event Viewer or with EvtxECmd. First check the type, the account and the source address together.",
      more: [["Event 4624, by Microsoft", "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624"], ["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    "rdp-in": {
      name: "Inbound RDP sessions",
      what: "Two Remote Desktop logs record people connecting to this machine from elsewhere.",
      why: "LocalSessionManager events 21 to 25 follow a session from sign-in to sign-off, disconnect and reconnect, usually with the source address.",
      cannot: "Despite its wording, RemoteConnectionManager event 1149 does not by itself prove someone got as far as a desktop. Look for event 21 as well.",
      where: "The TerminalServices-LocalSessionManager and TerminalServices-RemoteConnectionManager Operational logs",
      look: "Open both logs in Event Viewer. First check event 21 for source addresses and accounts you do not expect.",
      more: [["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    "log-cleared": {
      name: "Cleared event logs",
      what: "Windows writes event 1102 when the Security log is cleared, and event 104 when the System log or certain other logs are cleared.",
      why: "Clearing logs is unusual and is a common way to hide activity. The event normally names the account that did it.",
      cannot: "It does not tell you what was removed or why. Logs can also be damaged or stopped in ways that leave neither event.",
      where: "Security.evtx for 1102 and System.evtx for 104, in C:\\Windows\\System32\\winevt\\Logs\\",
      look: "Search both logs in Event Viewer for these numbers. First check the account and what else happened just before.",
      more: [["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    "service-installed": {
      name: "Service install events",
      what: "Event 7045 in the System log, and 4697 in the Security log, record a new service being installed.",
      why: "They give the time of installation and the program the service runs, which the registry may not.",
      cannot: "Event 4697 only appears if the right auditing is turned on. Many installs are normal software and updates.",
      where: "System.evtx and Security.evtx in C:\\Windows\\System32\\winevt\\Logs\\",
      look: "Filter for 7045 in Event Viewer or with EvtxECmd. First check for random looking names and commands that start cmd or PowerShell.",
      more: [["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    process: {
      name: "Process creation events",
      what: "Event 4688, and event 1 from the free Sysmon tool, record each program as it starts.",
      why: "They show what started what, under which account and often with the full command typed.",
      cannot: "Event 4688 is off by default and needs a further setting to include the command. Sysmon records nothing unless someone installed it beforehand.",
      where: "Security.evtx and the Microsoft-Windows-Sysmon Operational log",
      look: "Parse the logs with EvtxECmd and view them in Timeline Explorer. First check the parent program, such as an Office application starting PowerShell.",
      more: [["Sysmon, from Microsoft", "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon"], ["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    powershell: {
      name: "PowerShell history",
      what: "PowerShell, Windows' scripting tool, can log the code it runs as event 4104 and keeps a text file of typed commands.",
      why: "These can show exactly what commands an intruder used.",
      cannot: "Full script logging is off by default, though some suspicious code is logged anyway. The history file has no times and can be edited or deleted.",
      where: "%APPDATA%\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt and the PowerShell Operational log",
      look: "Open the history file in Notepad for each user, then filter for 4104 in Event Viewer. First check for downloads and long scrambled text.",
      more: [["PowerShell logging, by Microsoft", "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows"], ["EvtxECmd", "https://github.com/EricZimmerman/evtx"]]
    },
    defender: {
      name: "Defender events",
      what: "Microsoft Defender, the antivirus built into Windows, logs what it detects and changes to its settings.",
      why: "It shows threats found, protection being turned off and folders excluded from scanning.",
      cannot: "A detection does not mean the threat was stopped, and silence does not mean the machine is clean. Other antivirus products keep their own records.",
      where: "The Microsoft-Windows-Windows Defender Operational log",
      look: "Open the log in Event Viewer. First check 1116 (detected), 1117 (action taken), 5001 (real-time protection off) and 5007 (setting changed).",
      more: [["Defender event numbers, by Microsoft", "https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus"]]
    },
    srum: {
      name: "SRUM",
      what: "The System Resource Usage Monitor is a database where Windows records what programs used, including how much data each sent and received.",
      why: "It can show how much data a program sent out, hour by hour, for roughly the last 30 to 60 days. This helps when you suspect data was taken.",
      cannot: "It does not say where the data went or which files were in it. The time on a record is when it was written, usually at the end of the hour.",
      where: "C:\\Windows\\System32\\sru\\SRUDB.dat",
      look: "Parse it with Eric Zimmerman's SrumECmd, giving it the SOFTWARE hive too. First sort the network results by bytes sent.",
      more: [["SrumECmd", "https://github.com/EricZimmerman/Srum"], ["The ESE database format", "https://github.com/libyal/libesedb/blob/main/documentation/Extensible%20Storage%20Engine%20(ESE)%20Database%20File%20(EDB)%20format.asciidoc"]]
    },
    links: {
      name: "Shortcuts",
      what: "Windows often creates a small shortcut file, ending in .lnk, when a user opens a document or folder.",
      why: "It can show the path of a file a user opened, even if the file or the drive it was on has gone.",
      cannot: "Not every opening creates one, and a newer file of the same name can overwrite it. Users can delete them.",
      where: "C:\\Users\\<name>\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\",
      look: "Parse the folder with Eric Zimmerman's LECmd. First check for targets on USB drives or network shares.",
      more: [["LECmd", "https://github.com/EricZimmerman/LECmd"], ["Shortcuts, on ForensicsWiki", "https://forensics.wiki/lnk/"], ["The shortcut format", "https://github.com/libyal/liblnk/blob/main/documentation/Windows%20Shortcut%20File%20(LNK)%20format.asciidoc"]]
    },
    jumplists: {
      name: "Jump Lists",
      what: "Jump Lists are the recent file menus you see when you right click a program on the taskbar, saved as files.",
      why: "They link opened files to the program that opened them, often with more history than shortcut files.",
      cannot: "Not every program uses them, and the program is named only by a code. Entries can be cleared.",
      where: "AutomaticDestinations and CustomDestinations inside each user's Windows\\Recent folder",
      look: "Parse them with Eric Zimmerman's JLECmd. First check which program each list belongs to, then read its most recent files.",
      more: [["JLECmd", "https://github.com/EricZimmerman/JLECmd"], ["Jump lists, on ForensicsWiki", "https://forensics.wiki/jump_lists/"], ["The jump list format", "https://github.com/libyal/dtformats/blob/main/documentation/Jump%20lists%20format.asciidoc"]]
    },
    tasks: {
      name: "Scheduled tasks",
      what: "Scheduled tasks are instructions for Windows to run a program at a set time or when something happens.",
      why: "Intruders use them to run code again and again. Each task file shows what runs, when and as which account.",
      cannot: "The file does not prove the task ever ran, and the author and date written inside it can be faked. A deleted task leaves no file here.",
      where: "C:\\Windows\\System32\\Tasks\\",
      look: "The task files are plain XML, so open them in Notepad. First check the command being run, especially for tasks outside the Microsoft folder.",
      more: [["Task Scheduler, by Microsoft", "https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-start-page"]]
    },
    browser: {
      name: "Browser history",
      what: "Chrome, Edge, Firefox and the browsers built on them (Brave, Opera, Vivaldi, Tor and others) each keep a small database of the pages a person visited and the files they downloaded.",
      why: "It shows where a tool came from: the download, the site it was on and the minute it arrived. It also shows visits to file sharing and paste sites.",
      cannot: "A private window leaves nothing here, and history can be cleared. A visit does not show what was typed or uploaded on the page.",
      where: "C:\\Users\\<name>\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History (Edge is alike; Firefox keeps places.sqlite)",
      look: "Copy the History file and open it with Eric Zimmerman's SQLECmd, or any SQLite viewer. First read the downloads table, then the visits just before each download.",
      more: [["SQLECmd", "https://github.com/EricZimmerman/SQLECmd"]]
    },
    weblog: {
      name: "Web server logs",
      what: "A web server writes a line for every request: the time, the page, the address it came from and whether it worked. IIS, Apache, nginx and Tomcat each do this.",
      why: "When a break-in comes through a website, it starts here: the search for a way in, the page that was attacked, and each visit to a web shell left behind.",
      cannot: "What was sent to a page, in most cases, or who sat at the other address. A proxy or load balancer in front can put its own address on every line.",
      where: "C:\\inetpub\\logs\\LogFiles\\W3SVC1 for IIS, in UTC; the logs folder of Apache, nginx or Tomcat, often in local time",
      look: "Open the log in Notepad++ or load it into Excel. Pick out one address and read everything it did in order, then look for pages only that address ever asked for.",
      more: [["IIS log fields", "https://learn.microsoft.com/en-us/windows/win32/http/w3c-logging"], ["Web shells (NSA and ASD)", "https://github.com/nsacyber/Mitigating-Web-Shells"]]
    },
    "remote-tools": {
      name: "Remote control tool logs",
      what: "AnyDesk, TeamViewer and most other remote control tools write plain text logs of the sessions that came in to this machine and went out from it.",
      why: "They give the time of each session and a number or name for the other side, which the tool's maker can sometimes tie to an account.",
      cannot: "What was done in the session. The other side's number is not a person, and the logs are plain text that an intruder can delete or edit.",
      where: "C:\\ProgramData\\AnyDesk\\connection_trace.txt and ad_svc.trace; C:\\Program Files\\TeamViewer\\Connections_incoming.txt",
      look: "Open the files in Notepad. First match each session's time to the sign-ins and the files made in the minutes after it.",
      more: []
    },
    rclone: {
      name: "rclone settings",
      what: "rclone is a free tool that copies files to cloud storage. It keeps the places it was set up to copy to in a small text file, rclone.conf.",
      why: "It names where the data went: the kind of storage and often the account. Intruders use rclone a great deal to take files.",
      cannot: "What was copied, or whether a copy finished. The file also holds the passwords or keys for that storage, which Trawl never shows.",
      where: "C:\\Users\\<name>\\AppData\\Roaming\\rclone\\rclone.conf, or beside rclone.exe",
      look: "Open rclone.conf in Notepad and read each name in square brackets and its type line. Treat the file as a secret: it can open that storage.",
      more: []
    },
    ssh: {
      name: "SSH keys and known hosts",
      what: "OpenSSH keeps a list of the servers an account has connected to (known_hosts) and a list of keys allowed to sign in to this machine (authorized_keys).",
      why: "A key added to authorized_keys lets its holder back in without a password. known_hosts shows where an account went next.",
      cannot: "When a key was used. Host names in known_hosts can be stored scrambled, and then only the count is known.",
      where: "C:\\Users\\<name>\\.ssh\\ and C:\\ProgramData\\ssh\\administrators_authorized_keys",
      look: "Open the files in Notepad. First check each key's comment at the end of its line against the keys your own staff use.",
      more: []
    },
    shellbags: {
      name: "Shellbags",
      what: "Windows remembers how each folder window looked, and to do that it keeps a record of every folder a person opened in File Explorer.",
      why: "It shows folders a person browsed, including ones on network shares and USB drives, and folders that have since been deleted.",
      cannot: "Which files were opened, or that anything was copied. A folder's time is when its entry was last written, not each visit.",
      where: "UsrClass.dat under Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
      look: "Open the user's UsrClass.dat with Eric Zimmerman's ShellBags Explorer or SBECmd. First check for folders on other machines and removable drives.",
      more: [["SBECmd and ShellBags Explorer (on the tools page)", "https://ericzimmerman.github.io/"]]
    },
    ual: {
      name: "User Access Logging",
      what: "Windows Server keeps a database of which accounts and which addresses used its services, such as file sharing, day by day.",
      why: "It can go back two or three years, far longer than the event logs, and gives the client's address and the first and last day it was seen.",
      cannot: "What was done, or the time of day of each visit. A File Server row does not mean a file was opened: remote administration tools use the same sharing service. It exists on Windows Server only, not on desktop Windows, and is written about once a day, so the last day can be missing.",
      where: "C:\\Windows\\System32\\LogFiles\\Sum\\*.mdb",
      look: "Parse the folder with Eric Zimmerman's SumECmd. First check for addresses outside your network and accounts seen from new addresses.",
      more: [["User Access Logging, by Microsoft", "https://learn.microsoft.com/en-us/windows-server/administration/user-access-logging/get-started-with-user-access-logging"]]
    },
    timeline: {
      name: "Time line",
      what: "A time line puts events from many sources into one list in time order.",
      why: "It shows how events connect, such as a sign-in followed by a new file and then a program running. The order often matters more than any one time.",
      cannot: "A gap does not prove nothing happened, because records may be missing or removed. Events close together are not always connected.",
      where: "Built from the evidence above, with every time shown in UTC (the world's standard reference time)",
      look: "Load your results into Timeline Explorer and sort by time. First check the minutes before and after the earliest thing you know was bad.",
      more: [["Timeline Explorer (on the tools page)", "https://ericzimmerman.github.io/"], ["Timesketch", "https://timesketch.org/"], ["SANS Windows forensics poster", "https://www.sans.org/posters/windows-forensic-analysis"]]
    }
  };
})(typeof window !== "undefined" ? window : globalThis);
