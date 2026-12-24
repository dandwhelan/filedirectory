<#
.SYNOPSIS
    Collect-Trawl.ps1 - read-only triage collector for Trawl.

.DESCRIPTION
    Collects, into one zip, what Trawl reads from a Windows machine:

      Live\        the state of the running system (processes, connections,
                   services, tasks, autoruns, accounts, shares, Defender ...)
      Live\files.csv   a listing of every file on the drive
      Live\persistence.csv   what is still set to run, the odd ones first
      C\...        key artefact files, kept at their original paths
      collection.json  what was collected, with SHA-256 hashes, and what failed

    It only reads, and writes only to the output folder. Nothing is installed,
    nothing is uploaded and no security product is touched. README.md lists the
    side effects of running it, and what can cause network traffic. It works in Windows PowerShell 5.1 and in
    PowerShell 7 with no modules to install.

    Run it from an administrator prompt. Without administrator rights it warns
    and collects what it can.

    It does NOT collect $MFT or the change journal ($UsnJrnl:$J): they need
    raw volume reads. Use trawl-collect.exe for those.

.PARAMETER Out
    Folder to write the collection into. Default: the current folder.

.PARAMETER Drive
    Drive letter to list and copy artefact files from. Default: C.

.PARAMETER NoZip
    Leave the collection as a folder instead of zipping it.

.PARAMETER IncludeSecrets
    Also save the SAM and SECURITY registry hives. They hold password hashes,
    so they are left out unless this is given.

.PARAMETER IncludeToolSettings
    Also copy the settings of remote access and copying tools and of web
    servers, and saved Remote Desktop files (*.rdp in each user's Documents and
    Desktop). They can hold saved passwords or tokens, so they are left out
    unless this is given. Without it, the ones that are there are named in
    collection.json.

.PARAMETER IncludeScreens
    Also copy the Remote Desktop picture cache: small pieces of the screens of
    machines this one connected to. Without it, the files are only named.

.PARAMETER NoStrange
    Do not collect small text and script files from folders where they are
    unusual, such as C:\Users\Public and C:\Windows\Temp.

.PARAMETER WebDays
    Take web server logs written in this many days before now. Default: 60.
    0 means no limit.

.PARAMETER WebMaxMB
    Take at most this many MB of web server logs, the newest first. Default:
    2048. 0 means no limit.

.PARAMETER List
    Print what is collected, in groups, and stop. Nothing is collected.

.PARAMETER NoPersist
    Skip the check at the end of what is still set to run on this machine
    (services, tasks, start-up entries, remote access programs and more).

.PARAMETER Quiet
    No picture at the start, and no waiting for a key at the end.

.PARAMETER LiveOnly
    Only the live data: no file listing and no file copies. Quick.

.PARAMETER NoListing
    Skip the file listing (Live\files.csv), which is the slow part.

.PARAMETER NoCloud
    Leave cloud folders (OneDrive and the like) out of the file listing.
    Listing one can make the sync program fetch that folder's list of names.
    It does not fetch the contents of the files.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Collect-Trawl.ps1 -Out E:\cases\host1
#>
[CmdletBinding()]
param(
    [string]$Out = '',
    [string]$Drive = 'C',
    [switch]$NoZip,
    [switch]$IncludeSecrets,
    [switch]$IncludeToolSettings,
    [switch]$LiveOnly,
    [switch]$NoListing,
    [switch]$NoCloud,
    [switch]$IncludeScreens,
    [switch]$NoStrange,
    [ValidateRange(0, 36500)][int]$WebDays = 60,
    [ValidateRange(0, 1000000)][int]$WebMaxMB = 2048,
    [switch]$List,
    [switch]$NoPersist,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

$script:ToolName = 'Collect-Trawl.ps1'
$script:ToolVersion = '0.2.0'
$script:Inv = [System.Globalization.CultureInfo]::InvariantCulture
$script:Utf8 = New-Object System.Text.UTF8Encoding($false)      # UTF-8 without a byte order mark
$script:TimeFormat = 'yyyy-MM-ddTHH:mm:ss.fffffffZ'
$script:NeverTicks = (New-Object System.DateTime(1601, 1, 3)).Ticks
$script:CsvSpecial = [char[]]@(',', '"', "`r", "`n")

# The state of one run. Reset-Collection puts it back to empty.
$script:Files = New-Object System.Collections.ArrayList     # every file in the collection
$script:Errors = New-Object System.Collections.ArrayList    # everything that failed
$script:Notes = New-Object System.Collections.ArrayList
$script:NotCollected = New-Object System.Collections.ArrayList   # seen, and left out on purpose
$script:ListFailed = @{}    # folders already reported as not listable
$script:Listing = $null     # what the file listing left out
$script:HiveNote = $false   # the note about hives and their logs was added
$script:Stage = ''          # folder the collection is built in
$script:LiveDir = ''
$script:Root = ''           # root the artefact files are read from, e.g. C:\
$script:DriveLetter = 'C'
$script:IsLiveRoot = $true  # $true when Root is the drive Windows is running from
$script:Elevated = $false
$script:ProcNames = @{}
$script:SidNames = @{}
$script:Unread = 0          # per-file problems are counted, not printed one by one
$script:Seen = @{}          # what came of looking, by catalogue item
$script:Now = $null         # the one of those being counted at the moment
$script:Tried = @{}         # files already taken, or left and noted: each is dealt with once
$script:Picked = @{}        # files already weighed up by age and size
$script:NameCache = @{}     # names in folders of user profiles
$script:Catalogue = $null
$script:WebConf = $null
$script:SiteCount = 0
$script:Started = [System.DateTime]::UtcNow
$script:TranscriptFolder = ''
$script:SystemRootDrive = $true   # $true when the drive examined is the one Windows runs from
$script:WebLogDays = 60
$script:WebLogMaxMB = 2048
$script:SkipStrange = $false
$script:SkipListing = $false
$script:SkipPersist = $false
$script:OnlyLive = $false
$script:Rules = $null       # what persist.json says
$script:Still = New-Object System.Collections.ArrayList    # what is set to run
$script:Unseen = New-Object System.Collections.ArrayList   # what of it could not be read
$script:Users = New-Object System.Collections.ArrayList
$script:StillStep = ''
$script:StillNow = [System.DateTime]::UtcNow
$script:StillSince = $null
$script:StillProcs = @()
$script:BaseKeys = @{}
$script:OwnDisks = @{}
$script:FoundPrograms = @{}

# What is collected: a copy of targets.json, which is the one to change. A test
# compares the two, and 'go test -run TestShared -update' copies it here again.
#>>> targets.json
$script:CatalogueJson = @'
[
  {
    "id": "live",
    "name": "The machine as it is now",
    "question": "What is running, connected and signed in at this moment?",
    "items": [
      {
        "id": "live-system",
        "name": "System and time zone",
        "where": ["Live\\system.csv"],
        "why": "Says which Windows this is, when it last started and which time zone its clock is in.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-processes",
        "name": "Running programs",
        "where": ["Live\\processes.csv"],
        "why": "Shows every program that is running, what started it and the full command it was started with.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-network",
        "name": "Network connections",
        "where": [
          "Live\\tcp_connections.csv",
          "Live\\udp_listeners.csv",
          "Live\\netstat.txt"
        ],
        "why": "Shows which addresses the machine is talking to right now, and which program is doing it.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-sessions",
        "name": "People signed in",
        "where": ["Live\\sessions.txt"],
        "why": "Shows who is signed in, and whether they are at the machine or connected from elsewhere.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-services",
        "name": "Services",
        "where": ["Live\\services.csv"],
        "why": "Services start by themselves, so an unwanted program often hides as one.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-tasks",
        "name": "Scheduled tasks",
        "where": ["Live\\scheduled_tasks.csv"],
        "why": "Tasks run programs at set times, which is a common way to come back after a restart.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-autoruns",
        "name": "Programs that start by themselves",
        "where": ["Live\\autoruns.csv"],
        "why": "Lists what starts when the machine does or when somebody signs in.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-wmi",
        "name": "WMI subscriptions",
        "where": ["Live\\wmi_subscriptions.csv"],
        "why": "These run a command by themselves when something happens, and the usual lists of start-up items leave them out.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-bits",
        "name": "Background downloads",
        "where": ["Live\\bits_jobs.csv"],
        "why": "Windows can be told to fetch a file in the background and to run a command when it arrives.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-accounts",
        "name": "Accounts and administrators",
        "where": [
          "Live\\local_users.csv",
          "Live\\local_group_members.csv"
        ],
        "why": "Shows accounts that should not exist, and who is an administrator or may use Remote Desktop.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-shares",
        "name": "Shared folders and who is using them",
        "where": [
          "Live\\smb_shares.csv",
          "Live\\smb_sessions.csv",
          "Live\\smb_open_files.csv"
        ],
        "why": "Shows what this machine shares, and who has files open over the network.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-defender",
        "name": "Microsoft Defender",
        "where": [
          "Live\\defender_status.csv",
          "Live\\defender_detections.csv",
          "Live\\defender_exclusions.csv"
        ],
        "why": "Shows whether the antivirus was on, what it found and what it was told to ignore.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-shadow",
        "name": "Shadow copies",
        "where": ["Live\\shadow_copies.csv"],
        "why": "These are older copies of the drive; ransomware usually deletes them, so none can mean something.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-software",
        "name": "Installed software",
        "where": ["Live\\installed_software.csv"],
        "why": "Shows programs that were installed, such as a remote access tool nobody asked for.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-dns",
        "name": "Recent name lookups",
        "where": [
          "Live\\dns_cache.csv",
          "Live\\dns_cache.txt"
        ],
        "why": "Shows internet names this machine looked up a short time ago.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-firewall",
        "name": "Firewall rules",
        "where": ["Live\\firewall_rules.csv"],
        "why": "Shows openings that were made to let something in or out.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-adapters",
        "name": "Network adapters",
        "where": ["Live\\network_adapters.csv"],
        "why": "Gives the addresses of this machine, to match it with records from others.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-drives",
        "name": "Mapped drives",
        "where": ["Live\\mapped_drives.csv"],
        "why": "Shows which other machines each person had folders open on.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-usb",
        "name": "USB drives that were plugged in",
        "where": ["Live\\usb_storage.csv"],
        "why": "Shows USB drives this machine has seen, one way files leave.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "live-rdp",
        "name": "Remote Desktop settings",
        "where": ["Live\\rdp_settings.csv"],
        "why": "Shows whether Remote Desktop was on, on which port and how well it was protected.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      }
    ]
  },
  {
    "id": "files",
    "name": "Every file on the drive",
    "question": "Which files are here, which were here, and what changed?",
    "items": [
      {
        "id": "mft",
        "name": "The file table ($MFT)",
        "where": ["C:\\$MFT"],
        "why": "Lists every file on the drive with its times, and many that were deleted.",
        "kind": "index", "tools": "program", "switch": "", "server": false
      },
      {
        "id": "listing",
        "name": "A listing of every file",
        "where": ["Live\\files.csv"],
        "why": "Lists every file with its size and times, for when the file table cannot be read.",
        "kind": "index", "tools": "script", "switch": "", "server": false
      },
      {
        "id": "journal",
        "name": "The change journal ($J)",
        "where": ["C:\\$Extend\\$UsnJrnl:$J"],
        "why": "Records files being made, renamed and deleted, often for the last few days or weeks.",
        "kind": "journal", "tools": "program", "switch": "", "server": false
      },
      {
        "id": "recycle-bin",
        "name": "Recycle Bin records",
        "where": ["C:\\$Recycle.Bin\\*\\$I*"],
        "why": "Says what was put in the Recycle Bin, from where and when; the deleted files themselves are not taken.",
        "kind": "bin", "tools": "both", "switch": "", "server": false
      }
    ]
  },
  {
    "id": "ran",
    "name": "Programs that ran",
    "question": "Which programs were run, when, and by whom?",
    "items": [
      {
        "id": "prefetch",
        "name": "Prefetch",
        "where": ["C:\\Windows\\Prefetch\\*.pf"],
        "why": "Windows keeps one of these for most programs that ran, with the last eight times.",
        "kind": "prefetch", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "amcache",
        "name": "Amcache",
        "where": [
          "C:\\Windows\\AppCompat\\Programs\\Amcache.hve",
          "C:\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG1",
          "C:\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG2"
        ],
        "why": "Lists programs that were on this machine with a fingerprint of each, even after they were deleted.",
        "kind": "registry", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "srum",
        "name": "SRUM",
        "where": ["C:\\Windows\\System32\\sru\\SRUDB.dat"],
        "why": "Counts how much each program sent and received over about the last month, which can show data leaving.",
        "kind": "srum", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "pca",
        "name": "Program launch lists",
        "where": ["C:\\Windows\\appcompat\\pca\\*.txt"],
        "why": "Windows 11 writes down programs that were started by hand, with the time.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "clr-logs",
        "name": ".NET program names",
        "where": [
          "C:\\Users\\*\\AppData\\Local\\Microsoft\\CLR_*\\*.log",
          "C:\\Users\\*\\AppData\\Local\\Microsoft\\CLR_*\\UsageLogs\\*.log",
          "C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\CLR_*\\*.log",
          "C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\CLR_*\\UsageLogs\\*.log",
          "C:\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\Local\\Microsoft\\CLR_*\\*.log",
          "C:\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\Local\\Microsoft\\CLR_*\\UsageLogs\\*.log"
        ],
        "why": "Each file is named after a .NET program that ran, and many attack tools are .NET programs.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "crash-reports",
        "name": "Crash reports",
        "where": [
          "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive\\*\\Report.wer",
          "C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportQueue\\*\\Report.wer",
          "C:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\WER\\ReportArchive\\*\\Report.wer",
          "C:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\WER\\ReportQueue\\*\\Report.wer"
        ],
        "why": "When a program crashes Windows notes its path and time, and attack tools crash often.",
        "kind": "", "tools": "both", "switch": "", "server": false
      }
    ]
  },
  {
    "id": "events",
    "name": "Sign-ins and events",
    "question": "Who signed in, from where, and what did Windows record?",
    "items": [
      {
        "id": "event-logs",
        "name": "Event logs",
        "where": ["C:\\Windows\\System32\\winevt\\Logs\\*.evtx"],
        "why": "The diary Windows keeps: sign-ins, new services, antivirus warnings and much more.",
        "kind": "logs", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "user-access",
        "name": "User Access Logging",
        "where": ["C:\\Windows\\System32\\LogFiles\\Sum\\*.mdb"],
        "why": "A server notes which account used it from which address, for up to three years.",
        "kind": "ual", "tools": "both", "switch": "", "server": true
      },
      {
        "id": "firewall-log",
        "name": "Firewall log",
        "where": ["C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall*"],
        "why": "Lists connections that were allowed or refused, if somebody had turned this on.",
        "kind": "", "tools": "both", "switch": "", "server": false
      }
    ]
  },
  {
    "id": "registry",
    "name": "The registry",
    "question": "How is Windows set up, and what has each person used?",
    "items": [
      {
        "id": "registry-system",
        "name": "System registry",
        "where": [
          "C:\\Windows\\System32\\config\\SYSTEM",
          "C:\\Windows\\System32\\config\\SYSTEM.LOG1",
          "C:\\Windows\\System32\\config\\SYSTEM.LOG2",
          "C:\\Windows\\System32\\config\\SOFTWARE",
          "C:\\Windows\\System32\\config\\SOFTWARE.LOG1",
          "C:\\Windows\\System32\\config\\SOFTWARE.LOG2"
        ],
        "why": "Holds the settings of the machine, with its services, installed programs and USB drives.",
        "kind": "registry", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "registry-users",
        "name": "Each person's registry",
        "where": [
          "C:\\Users\\*\\NTUSER.DAT",
          "C:\\Users\\*\\NTUSER.DAT.LOG1",
          "C:\\Users\\*\\NTUSER.DAT.LOG2",
          "C:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat",
          "C:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat.LOG1",
          "C:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat.LOG2"
        ],
        "why": "Shows which folders and programs each person opened, and what starts when they sign in.",
        "kind": "registry", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "registry-secrets",
        "name": "Registry with password hashes",
        "where": [
          "C:\\Windows\\System32\\config\\SAM",
          "C:\\Windows\\System32\\config\\SAM.LOG1",
          "C:\\Windows\\System32\\config\\SAM.LOG2",
          "C:\\Windows\\System32\\config\\SECURITY",
          "C:\\Windows\\System32\\config\\SECURITY.LOG1",
          "C:\\Windows\\System32\\config\\SECURITY.LOG2"
        ],
        "why": "Holds local accounts and their password hashes, so it is only taken when asked for.",
        "kind": "registry", "tools": "both", "switch": "-secrets", "server": false
      }
    ]
  },
  {
    "id": "people",
    "name": "What people opened and typed",
    "question": "Which files were opened, and which commands were typed?",
    "items": [
      {
        "id": "recent",
        "name": "Recent files and jump lists",
        "where": ["C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\**"],
        "why": "Windows makes a shortcut for each file a person opens, and keeps it after the file is gone.",
        "kind": "links", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "powershell-history",
        "name": "PowerShell history",
        "where": ["C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt"],
        "why": "The commands each person typed into PowerShell, in order.",
        "kind": "history", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "transcripts",
        "name": "PowerShell transcripts",
        "where": [
          "C:\\Users\\*\\Documents\\PowerShell_transcript*.txt",
          "C:\\Users\\*\\Documents\\20*\\PowerShell_transcript*.txt",
          "C:\\Users\\*\\OneDrive*\\Documents\\PowerShell_transcript*.txt",
          "C:\\Users\\*\\OneDrive*\\Documents\\20*\\PowerShell_transcript*.txt",
          "C:\\PSTranscript*\\PowerShell_transcript*.txt",
          "C:\\PSTranscript*\\*\\PowerShell_transcript*.txt",
          "C:\\Transcripts\\PowerShell_transcript*.txt",
          "C:\\Transcripts\\*\\PowerShell_transcript*.txt",
          "C:\\Windows\\System32\\20*\\PowerShell_transcript*.txt",
          "C:\\Windows\\SysWOW64\\20*\\PowerShell_transcript*.txt"
        ],
        "why": "Commands together with what they answered, if somebody had turned this on; the folder set by policy is looked in too.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "activities",
        "name": "Windows Timeline",
        "where": [
          "C:\\Users\\*\\AppData\\Local\\ConnectedDevicesPlatform\\*\\ActivitiesCache.db",
          "C:\\Users\\*\\AppData\\Local\\ConnectedDevicesPlatform\\*\\ActivitiesCache.db-wal"
        ],
        "why": "Lists programs and files each person used, and for how long.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "screen-pieces",
        "name": "Pieces of Remote Desktop screens",
        "where": ["C:\\Users\\*\\AppData\\Local\\Microsoft\\Terminal Server Client\\Cache\\*"],
        "why": "Small pictures of the screens of machines this one connected to, so they are only taken when asked for.",
        "kind": "", "tools": "both", "switch": "-screens", "server": false
      }
    ]
  },
  {
    "id": "browsers",
    "name": "Web browsers",
    "question": "Which sites were visited, and what was downloaded?",
    "items": [
      {
        "id": "chromium-history",
        "name": "History of Chrome, Edge and their relatives",
        "where": [
          "C:\\Users\\*\\AppData\\Local\\*\\User Data\\*\\History",
          "C:\\Users\\*\\AppData\\Local\\*\\*\\User Data\\*\\History",
          "C:\\Users\\*\\AppData\\Local\\*\\*\\*\\User Data\\*\\History",
          "C:\\Users\\*\\AppData\\Local\\Packages\\*\\LocalCache\\Local\\*\\User Data\\*\\History",
          "C:\\Users\\*\\AppData\\Roaming\\*\\User Data\\*\\History",
          "C:\\Users\\*\\AppData\\Roaming\\Opera Software\\*\\History",
          "C:\\Users\\*\\AppData\\Roaming\\Opera Software\\*\\*\\History"
        ],
        "why": "Sites and downloads from Chrome, Edge, Brave, Opera, Vivaldi, Arc, Comet and any other browser built the same way.",
        "kind": "browser", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "firefox-history",
        "name": "History of Firefox and its relatives",
        "where": [
          "C:\\Users\\*\\AppData\\Roaming\\*\\Profiles\\*\\places.sqlite",
          "C:\\Users\\*\\AppData\\Roaming\\*\\Profiles\\*\\places.sqlite-wal",
          "C:\\Users\\*\\AppData\\Roaming\\*\\*\\Profiles\\*\\places.sqlite",
          "C:\\Users\\*\\AppData\\Roaming\\*\\*\\Profiles\\*\\places.sqlite-wal",
          "C:\\Users\\*\\AppData\\Local\\Packages\\*\\LocalCache\\Roaming\\Mozilla\\Firefox\\Profiles\\*\\places.sqlite",
          "C:\\Users\\*\\AppData\\Local\\Packages\\*\\LocalCache\\Roaming\\Mozilla\\Firefox\\Profiles\\*\\places.sqlite-wal",
          "C:\\Users\\*\\Desktop\\Tor Browser\\Browser\\TorBrowser\\Data\\Browser\\profile.default\\places.sqlite",
          "C:\\Users\\*\\Desktop\\Tor Browser\\Browser\\TorBrowser\\Data\\Browser\\profile.default\\places.sqlite-wal",
          "C:\\Users\\*\\Downloads\\Tor Browser\\Browser\\TorBrowser\\Data\\Browser\\profile.default\\places.sqlite",
          "C:\\Users\\*\\Downloads\\Tor Browser\\Browser\\TorBrowser\\Data\\Browser\\profile.default\\places.sqlite-wal"
        ],
        "why": "Sites, bookmarks and downloads from Firefox, LibreWolf, Waterfox, Zen, Pale Moon and Tor Browser.",
        "kind": "browser", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "bookmarks",
        "name": "Bookmarks",
        "where": [
          "C:\\Users\\*\\AppData\\Local\\*\\User Data\\*\\Bookmarks",
          "C:\\Users\\*\\AppData\\Local\\*\\*\\User Data\\*\\Bookmarks",
          "C:\\Users\\*\\AppData\\Local\\*\\*\\*\\User Data\\*\\Bookmarks",
          "C:\\Users\\*\\AppData\\Local\\Packages\\*\\LocalCache\\Local\\*\\User Data\\*\\Bookmarks",
          "C:\\Users\\*\\AppData\\Roaming\\*\\User Data\\*\\Bookmarks",
          "C:\\Users\\*\\AppData\\Roaming\\Opera Software\\*\\Bookmarks",
          "C:\\Users\\*\\AppData\\Roaming\\Opera Software\\*\\*\\Bookmarks"
        ],
        "why": "Sites a person saved, which can include a file sharing or web mail account.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "extensions",
        "name": "Browser extensions",
        "where": [
          "C:\\Users\\*\\AppData\\Local\\*\\User Data\\*\\Extensions\\*\\*\\manifest.json",
          "C:\\Users\\*\\AppData\\Local\\*\\*\\User Data\\*\\Extensions\\*\\*\\manifest.json",
          "C:\\Users\\*\\AppData\\Local\\*\\*\\*\\User Data\\*\\Extensions\\*\\*\\manifest.json",
          "C:\\Users\\*\\AppData\\Local\\Packages\\*\\LocalCache\\Local\\*\\User Data\\*\\Extensions\\*\\*\\manifest.json",
          "C:\\Users\\*\\AppData\\Roaming\\*\\User Data\\*\\Extensions\\*\\*\\manifest.json",
          "C:\\Users\\*\\AppData\\Roaming\\Opera Software\\*\\Extensions\\*\\*\\manifest.json",
          "C:\\Users\\*\\AppData\\Roaming\\Opera Software\\*\\*\\Extensions\\*\\*\\manifest.json",
          "C:\\Users\\*\\AppData\\Roaming\\*\\Profiles\\*\\extensions.json",
          "C:\\Users\\*\\AppData\\Roaming\\*\\*\\Profiles\\*\\extensions.json",
          "C:\\Users\\*\\AppData\\Local\\Packages\\*\\LocalCache\\Roaming\\Mozilla\\Firefox\\Profiles\\*\\extensions.json"
        ],
        "why": "Says what each browser add-on is and what it is allowed to do, because a bad one can read every page.",
        "kind": "", "tools": "both", "switch": "", "server": false
      }
    ]
  },
  {
    "id": "remote",
    "name": "Remote access tools",
    "question": "Who could control this machine from elsewhere, and when did they?",
    "items": [
      {
        "id": "anydesk",
        "name": "AnyDesk",
        "where": [
          "C:\\ProgramData\\AnyDesk\\ad_svc.trace",
          "C:\\ProgramData\\AnyDesk\\ad.trace",
          "C:\\ProgramData\\AnyDesk\\connection_trace.txt",
          "C:\\ProgramData\\AnyDesk\\file_transfer_trace.txt",
          "C:\\ProgramData\\AnyDesk\\ad_*\\*.trace",
          "C:\\ProgramData\\AnyDesk\\ad_*\\connection_trace.txt",
          "C:\\Users\\*\\AppData\\Roaming\\AnyDesk\\ad.trace",
          "C:\\Users\\*\\AppData\\Roaming\\AnyDesk\\connection_trace.txt",
          "C:\\Users\\*\\AppData\\Roaming\\AnyDesk\\file_transfer_trace.txt",
          "C:\\Users\\*\\AppData\\Roaming\\AnyDesk\\ad_*\\*.trace",
          "C:\\Users\\*\\AppData\\Roaming\\AnyDesk\\ad_*\\connection_trace.txt"
        ],
        "why": "Shows who connected with AnyDesk, from which address, and which files were copied.",
        "kind": "tools", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "teamviewer",
        "name": "TeamViewer",
        "where": [
          "C:\\Program Files*\\TeamViewer\\Connections_incoming.txt",
          "C:\\Program Files*\\TeamViewer\\TeamViewer*_Logfile*.log",
          "C:\\Users\\*\\AppData\\Roaming\\TeamViewer\\Connections.txt",
          "C:\\Users\\*\\AppData\\Roaming\\TeamViewer\\TeamViewer*_Logfile*.log"
        ],
        "why": "Shows who connected with TeamViewer, when, and for how long.",
        "kind": "tools", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "screenconnect",
        "name": "ScreenConnect",
        "where": [
          "C:\\Program Files*\\ScreenConnect\\App_Data\\Session.db",
          "C:\\Program Files*\\ScreenConnect\\App_Data\\Session.db-wal",
          "C:\\Windows\\Temp\\ScreenConnect\\*\\*.ps1",
          "C:\\Windows\\Temp\\ScreenConnect\\*\\*.cmd",
          "C:\\Windows\\SystemTemp\\ScreenConnect\\*\\*.ps1",
          "C:\\Windows\\SystemTemp\\ScreenConnect\\*\\*.cmd"
        ],
        "why": "Shows sessions on a ScreenConnect server, and scripts that were sent to this machine through it.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "splashtop",
        "name": "Splashtop",
        "where": [
          "C:\\Program Files*\\Splashtop\\Splashtop Remote\\Server\\log\\*.txt",
          "C:\\Program Files*\\Splashtop\\Splashtop Remote\\Server\\log\\*.log",
          "C:\\ProgramData\\Splashtop\\Temp\\log\\*.txt",
          "C:\\ProgramData\\Splashtop\\Temp\\log\\*.log"
        ],
        "why": "Shows who connected with Splashtop, and which files were copied.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "rustdesk",
        "name": "RustDesk",
        "where": [
          "C:\\Users\\*\\AppData\\Roaming\\RustDesk\\log\\*.log",
          "C:\\Users\\*\\AppData\\Roaming\\RustDesk\\log\\*\\*.log",
          "C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\RustDesk\\log\\*.log",
          "C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\RustDesk\\log\\*\\*.log"
        ],
        "why": "Shows when RustDesk was running and connected.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "hoptodesk",
        "name": "HopToDesk",
        "where": [
          "C:\\Users\\*\\AppData\\Roaming\\HopToDesk\\*.log",
          "C:\\Users\\*\\AppData\\Roaming\\HopToDesk\\config\\*.log",
          "C:\\Users\\*\\AppData\\Roaming\\HopToDesk\\log\\*.log",
          "C:\\Users\\*\\AppData\\Roaming\\HopToDesk\\log\\*\\*.log",
          "C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\HopToDesk\\log\\*.log",
          "C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\HopToDesk\\log\\*\\*.log"
        ],
        "why": "Shows when HopToDesk was running and connected.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "atera",
        "name": "Atera",
        "where": [
          "C:\\Program Files*\\ATERA Networks\\AteraAgent\\log.txt",
          "C:\\Program Files*\\ATERA Networks\\AteraAgent\\Packages\\*\\log.txt"
        ],
        "why": "Shows commands that were sent to this machine through Atera, with their answers.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "simplehelp",
        "name": "SimpleHelp",
        "where": [
          "C:\\ProgramData\\JWrapper-*\\*.log",
          "C:\\ProgramData\\JWrapper-*\\logs\\*.log",
          "C:\\Users\\*\\AppData\\Roaming\\JWrapper-*\\*.log",
          "C:\\Users\\*\\AppData\\Roaming\\JWrapper-*\\logs\\*.log",
          "C:\\Program Files*\\SimpleHelp\\logs\\*.log"
        ],
        "why": "Shows when SimpleHelp was running, a tool several ransomware groups have used.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "meshagent",
        "name": "MeshAgent and Tactical RMM",
        "where": [
          "C:\\Program Files*\\Mesh Agent\\*.log",
          "C:\\Program Files*\\TacticalAgent\\*.log",
          "C:\\ProgramData\\TacticalRMM\\*.txt",
          "C:\\ProgramData\\TacticalRMM\\*.log"
        ],
        "why": "Shows when these free remote management tools were running.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "netsupport",
        "name": "NetSupport Manager",
        "where": [
          "C:\\Program Files*\\NetSupport\\NetSupport Manager\\*.log",
          "C:\\ProgramData\\NetSupport\\*.log",
          "C:\\ProgramData\\NetSupport\\*\\*.log"
        ],
        "why": "Shows use of NetSupport, a school and office tool that is often misused.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "logmein",
        "name": "LogMeIn and GoTo",
        "where": [
          "C:\\ProgramData\\LogMeIn\\*.log",
          "C:\\ProgramData\\LogMeIn\\Logs\\*",
          "C:\\Users\\*\\AppData\\Local\\Temp\\LogMeInLogs\\**",
          "C:\\Program Files*\\GoTo Resolve Unattended\\*\\*.log",
          "C:\\Program Files*\\GoTo\\GoTo Resolve Unattended\\*\\*.log"
        ],
        "why": "Shows who connected with LogMeIn, GoToAssist or GoTo Resolve.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "level",
        "name": "Level",
        "where": ["C:\\Program Files*\\Level\\*.log"],
        "why": "Shows when somebody watched the screen or opened a terminal with Level.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "action1",
        "name": "Action1",
        "where": ["C:\\Windows\\Action1\\action1_log_*.log"],
        "why": "Shows connections and commands sent through Action1.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "zoho",
        "name": "Zoho Assist",
        "where": [
          "C:\\Program Files*\\ZohoMeeting\\UnAttended\\ZohoMeeting\\log\\*.log",
          "C:\\Program Files*\\ZohoMeeting\\UnAttended\\ZohoMeeting\\log\\*.txt",
          "C:\\Program Files*\\ZohoMeeting\\UnAttended\\ZohoMeeting\\logs\\*.log",
          "C:\\Program Files*\\ZohoMeeting\\UnAttended\\ZohoMeeting\\logs\\*.txt",
          "C:\\ProgramData\\ZohoMeeting\\log\\*.log",
          "C:\\ProgramData\\ZohoMeeting\\log\\*.txt",
          "C:\\ProgramData\\ZohoMeeting\\logs\\*.log",
          "C:\\ProgramData\\ZohoMeeting\\logs\\*.txt",
          "C:\\Users\\*\\AppData\\Local\\ZohoMeeting\\log\\*.log",
          "C:\\Users\\*\\AppData\\Local\\ZohoMeeting\\log\\*.txt",
          "C:\\Users\\*\\AppData\\Local\\ZohoMeeting\\logs\\*.log",
          "C:\\Users\\*\\AppData\\Local\\ZohoMeeting\\logs\\*.txt"
        ],
        "why": "Shows when Zoho Assist was running and connected.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "ultraviewer",
        "name": "UltraViewer",
        "where": [
          "C:\\Program Files*\\UltraViewer\\ConnectionLog.Log",
          "C:\\Program Files*\\UltraViewer\\UltraViewerService_log.txt",
          "C:\\Users\\*\\AppData\\Roaming\\UltraViewer\\*.log",
          "C:\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\Roaming\\UltraViewer\\*.log"
        ],
        "why": "Shows who connected with UltraViewer, a tool common in fake support calls.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "dwagent",
        "name": "DWAgent",
        "where": [
          "C:\\ProgramData\\DWAgent*\\*.log*",
          "C:\\Program Files*\\DWAgent\\*.log*"
        ],
        "why": "Shows when DWAgent was running and connected.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "remote-utilities",
        "name": "Remote Utilities and RMS",
        "where": [
          "C:\\Program Files*\\Remote Utilities - Host\\Logs\\rut_log_*.html",
          "C:\\ProgramData\\Remote Utilities\\Logs\\rut_log_*.html",
          "C:\\ProgramData\\Remote Utilities\\install.log",
          "C:\\Program Files*\\Remote Manipulator System - Host\\Logs\\rms_log_*.html",
          "C:\\ProgramData\\Remote Manipulator System\\Logs\\rms_log_*.html",
          "C:\\ProgramData\\Remote Manipulator System\\install.log"
        ],
        "why": "Shows who connected with Remote Utilities or its Russian twin, and when it was installed.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "ammyy",
        "name": "Ammyy Admin",
        "where": ["C:\\ProgramData\\AMMYY\\*.log"],
        "why": "Shows who connected with Ammyy Admin, an old tool still used in fake support calls.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "supremo",
        "name": "Supremo",
        "where": [
          "C:\\ProgramData\\SupremoRemoteDesktop\\Log\\*.log",
          "C:\\Users\\*\\AppData\\Local\\Temp\\SupremoRemoteDesktop\\Log\\*.log"
        ],
        "why": "Shows who connected with Supremo, and which files were copied.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "vnc",
        "name": "VNC and Radmin",
        "where": [
          "C:\\ProgramData\\RealVNC-Service\\vncserver.log*",
          "C:\\Users\\*\\AppData\\Local\\RealVNC\\vnc*.log*",
          "C:\\ProgramData\\TightVNC\\Server\\Logs\\*.log",
          "C:\\Program Files*\\uvnc bvba\\UltraVNC\\*.log",
          "C:\\Program Files*\\UltraVNC\\*.log",
          "C:\\Windows\\SysWOW64\\rserver30\\Radm_log.htm",
          "C:\\Windows\\System32\\rserver30\\Radm_log.htm"
        ],
        "why": "Shows who connected with RealVNC, TightVNC, UltraVNC or Radmin.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "quick-assist",
        "name": "Quick Assist",
        "where": [
          "C:\\Users\\*\\AppData\\Local\\Temp\\QuickAssist\\EBWebView\\*\\History",
          "C:\\Users\\*\\AppData\\Local\\Temp\\RemoteHelp\\EBWebView\\*\\History"
        ],
        "why": "Shows when somebody was let in with the help tool that comes with Windows.",
        "kind": "browser", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "tunnels",
        "name": "Tunnels",
        "where": [
          "C:\\ProgramData\\Tailscale\\*.txt",
          "C:\\ProgramData\\Tailscale\\Logs\\*.txt",
          "C:\\ProgramData\\Tailscale\\Logs\\*.log",
          "C:\\ProgramData\\cloudflared\\*.log",
          "C:\\Users\\*\\.cloudflared\\*.log",
          "C:\\Windows\\System32\\config\\systemprofile\\.cloudflared\\*.log"
        ],
        "why": "Tailscale and cloudflared open a private way in past the firewall, and their logs say when.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "other-remote",
        "name": "Other remote tools",
        "where": [
          "C:\\Windows\\Temp\\FleetDeck\\*.log",
          "C:\\ProgramData\\Syncro\\logs\\*.log",
          "C:\\ProgramData\\GetSupportService*\\Logs\\*.log",
          "C:\\ProgramData\\CentraStage\\AEMAgent\\DataLog\\*.log",
          "C:\\Users\\*\\AppData\\Roaming\\Parsec\\log.txt",
          "C:\\ProgramData\\Parsec\\log.txt",
          "C:\\ProgramData\\NinjaRMMAgent\\logs\\*.log",
          "C:\\Program Files*\\ITarian\\Endpoint Manager\\rmmlogs\\*",
          "C:\\Program Files*\\Comodo\\Endpoint Manager\\rmmlogs\\*",
          "C:\\Program Files*\\ISL Online\\ISL AlwaysOn\\*.out",
          "C:\\Program Files*\\ISL Online\\ISL AlwaysOn\\sessions\\*\\trace.out",
          "C:\\Users\\*\\AppData\\Local\\ISL Online Cache\\ISL Light Client\\*\\ISLClient.out",
          "C:\\ProgramData\\Getscreen.me\\*.log",
          "C:\\Users\\*\\AppData\\Local\\Getscreen.me\\*.log",
          "C:\\Program Files*\\Xeox\\*.log",
          "C:\\Program Files*\\Kaseya\\*\\agentmon.log*",
          "C:\\ProgramData\\Kaseya\\Log\\*\\*.log",
          "C:\\Program Files*\\ehorus_agent\\ehorus_agent.log"
        ],
        "why": "FleetDeck, Syncro, N-able, Datto, Parsec, NinjaOne, ITarian, ISL, Getscreen, Xeox, Kaseya and eHorus.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "ssh",
        "name": "SSH known machines and keys",
        "where": [
          "C:\\Users\\*\\.ssh\\known_hosts",
          "C:\\Users\\*\\.ssh\\authorized_keys",
          "C:\\ProgramData\\ssh\\administrators_authorized_keys",
          "C:\\ProgramData\\ssh\\sshd_config",
          "C:\\ProgramData\\ssh\\logs\\*.log"
        ],
        "why": "Shows which machines were reached with SSH and who may sign in to this one; private keys are never taken.",
        "kind": "tools", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "saved-rdp",
        "name": "Saved Remote Desktop connections",
        "where": [
          "C:\\Users\\*\\Documents\\*.rdp",
          "C:\\Users\\*\\Desktop\\*.rdp"
        ],
        "why": "Names machines a person connected to, but can hold a saved password.",
        "kind": "tools", "tools": "both", "switch": "-tool-settings", "server": false
      },
      {
        "id": "remote-settings",
        "name": "Settings of remote access tools",
        "where": [
          "C:\\ProgramData\\AnyDesk\\*.conf",
          "C:\\Users\\*\\AppData\\Roaming\\AnyDesk\\*.conf",
          "C:\\Program Files*\\ScreenConnect Client*\\system.config",
          "C:\\ProgramData\\ScreenConnect Client*\\user.config",
          "C:\\Program Files*\\ScreenConnect\\App_Data\\User.xml",
          "C:\\Users\\*\\AppData\\Roaming\\RustDesk\\config\\*.toml",
          "C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Roaming\\RustDesk\\config\\*.toml",
          "C:\\Users\\*\\AppData\\Roaming\\HopToDesk\\config\\*.toml",
          "C:\\ProgramData\\JWrapper-*\\JWAppsSharedConfig\\serviceconfig.xml",
          "C:\\Users\\*\\AppData\\Roaming\\JWrapper-*\\JWAppsSharedConfig\\serviceconfig.xml",
          "C:\\Program Files*\\Mesh Agent\\*.msh",
          "C:\\Program Files*\\NetSupport\\NetSupport Manager\\client32.ini",
          "C:\\ProgramData\\*\\client32.ini",
          "C:\\Users\\*\\AppData\\Roaming\\*\\client32.ini",
          "C:\\Users\\*\\AppData\\Local\\*\\client32.ini",
          "C:\\Program Files*\\ZohoMeeting\\UnAttended\\ZohoMeeting\\*.conf",
          "C:\\ProgramData\\DWAgent*\\config.json",
          "C:\\Program Files*\\DWAgent\\config.json",
          "C:\\ProgramData\\AMMYY\\settings*.bin",
          "C:\\ProgramData\\Google\\Chrome Remote Desktop\\host.json",
          "C:\\Program Files*\\uvnc bvba\\UltraVNC\\ultravnc.ini",
          "C:\\Program Files*\\UltraVNC\\ultravnc.ini",
          "C:\\Program Files*\\ehorus_agent\\ehorus_agent.conf",
          "C:\\Users\\*\\AppData\\Local\\ngrok\\ngrok.yml",
          "C:\\Users\\*\\.ngrok2\\ngrok.yml",
          "C:\\Users\\*\\.cloudflared\\config.yml",
          "C:\\Windows\\System32\\config\\systemprofile\\.cloudflared\\config.yml",
          "C:\\ProgramData\\ZeroTier\\One\\networks.d\\*.conf"
        ],
        "why": "Often names the server that controlled this machine, but can hold passwords or tokens that still work.",
        "kind": "", "tools": "both", "switch": "-tool-settings", "server": false
      }
    ]
  },
  {
    "id": "leaving",
    "name": "Files coming and going",
    "question": "Could files have been copied out or brought in?",
    "items": [
      {
        "id": "copy-logs",
        "name": "Logs of copying tools",
        "where": [
          "C:\\Users\\*\\AppData\\Local\\Mega Limited\\MEGAsync\\logs\\*.log",
          "C:\\Users\\*\\AppData\\Roaming\\FreeFileSync\\Logs\\*.html",
          "C:\\Users\\*\\AppData\\Local\\GoodSync\\GoodSync-*.log",
          "C:\\Users\\*\\.azcopy\\*.log"
        ],
        "why": "Lists files that MEGA, FreeFileSync, GoodSync or AzCopy copied somewhere.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "copy-settings",
        "name": "Settings of copying tools",
        "where": [
          "C:\\Users\\*\\AppData\\Roaming\\rclone\\rclone.conf",
          "C:\\Users\\*\\.config\\rclone\\rclone.conf",
          "C:\\Users\\*\\AppData\\Roaming\\WinSCP.ini",
          "C:\\Users\\*\\AppData\\Roaming\\FileZilla\\sitemanager.xml",
          "C:\\Users\\*\\AppData\\Roaming\\FileZilla\\recentservers.xml"
        ],
        "why": "Says where rclone, WinSCP or FileZilla could send files, but can hold passwords or tokens that still work.",
        "kind": "tools", "tools": "both", "switch": "-tool-settings", "server": false
      },
      {
        "id": "bits",
        "name": "Background downloads",
        "where": [
          "C:\\ProgramData\\Microsoft\\Network\\Downloader\\qmgr*",
          "C:\\ProgramData\\Microsoft\\Network\\Downloader\\edb*.log"
        ],
        "why": "Windows can download files quietly in the background, and attackers use the same service.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "url-cache",
        "name": "Addresses Windows fetched by itself",
        "where": [
          "C:\\Users\\*\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\MetaData\\*",
          "C:\\Windows\\System32\\config\\systemprofile\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\MetaData\\*",
          "C:\\Windows\\SysWOW64\\config\\systemprofile\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\MetaData\\*",
          "C:\\Windows\\ServiceProfiles\\*\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\MetaData\\*"
        ],
        "why": "Holds addresses fetched with certutil, a built-in tool often misused to download programs.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "device-log",
        "name": "Device log",
        "where": [
          "C:\\Windows\\INF\\setupapi.dev.log",
          "C:\\Windows\\INF\\setupapi.dev.*.log"
        ],
        "why": "Notes the first time each USB drive or other device was plugged in.",
        "kind": "tools", "tools": "both", "switch": "", "server": false
      }
    ]
  },
  {
    "id": "staying",
    "name": "Ways to stay on a machine",
    "question": "What was set up to run again, or changed to stay hidden?",
    "items": [
      {
        "id": "persistence",
        "name": "What is still set to run",
        "where": ["Live\\persistence.csv"],
        "why": "Lists everything that is set to start by itself, with the few that stand out at the top and how to turn each one off.",
        "kind": "live", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "task-files",
        "name": "Scheduled task files",
        "where": ["C:\\Windows\\System32\\Tasks\\**"],
        "why": "Each file is one task: what it runs, when, and who made it.",
        "kind": "tasks", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "old-tasks",
        "name": "Older scheduled tasks",
        "where": [
          "C:\\Windows\\Tasks\\*.job",
          "C:\\Windows\\Tasks\\SchedLgU.txt",
          "C:\\Windows\\SchedLgU.txt"
        ],
        "why": "Tasks made the old way, and the log of when they ran.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "startup",
        "name": "Startup folders",
        "where": [
          "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\*",
          "C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\*"
        ],
        "why": "Anything here runs when somebody signs in; programs are named, not copied.",
        "kind": "links", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "wmi",
        "name": "WMI repository",
        "where": [
          "C:\\Windows\\System32\\wbem\\Repository\\OBJECTS.DATA",
          "C:\\Windows\\System32\\wbem\\Repository\\INDEX.BTR",
          "C:\\Windows\\System32\\wbem\\Repository\\MAPPING*.MAP"
        ],
        "why": "Windows can be told to run something whenever an event happens, and that is written only here.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "policy-scripts",
        "name": "Group Policy scripts",
        "where": [
          "C:\\Windows\\System32\\GroupPolicy\\Machine\\Scripts\\**",
          "C:\\Windows\\System32\\GroupPolicy\\User\\Scripts\\**",
          "C:\\Windows\\System32\\GroupPolicyUsers\\*\\User\\Scripts\\**"
        ],
        "why": "Scripts set to run at start-up or sign-in; programs are named, not copied.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "hosts-file",
        "name": "Hosts file",
        "where": ["C:\\Windows\\System32\\drivers\\etc\\hosts"],
        "why": "Can send a well-known internet name to the wrong place, or block antivirus updates.",
        "kind": "tools", "tools": "both", "switch": "", "server": false
      }
    ]
  },
  {
    "id": "antivirus",
    "name": "Antivirus",
    "question": "What did Microsoft Defender see?",
    "items": [
      {
        "id": "defender-log",
        "name": "Microsoft Defender log",
        "where": ["C:\\ProgramData\\Microsoft\\Windows Defender\\Support\\MPLog-*.log"],
        "why": "A long record of programs Defender looked at, with their paths, kept for months.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "defender-history",
        "name": "Microsoft Defender detections",
        "where": ["C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\Service\\DetectionHistory\\**"],
        "why": "One record for each thing Defender caught; the caught files themselves are not taken.",
        "kind": "", "tools": "both", "switch": "", "server": false
      }
    ]
  },
  {
    "id": "web",
    "name": "Web servers",
    "question": "Did somebody break in through a website on this machine?",
    "items": [
      {
        "id": "iis-logs",
        "name": "IIS logs",
        "where": [
          "C:\\inetpub\\logs\\LogFiles\\*.log",
          "C:\\inetpub\\logs\\LogFiles\\*\\*.log",
          "C:\\inetpub\\logs\\wmsvc\\*\\*.log",
          "C:\\Windows\\System32\\LogFiles\\W3SVC*\\*.log"
        ],
        "why": "Every request to a website on this machine; folders named in the IIS settings are looked in too.",
        "kind": "weblog", "tools": "both", "switch": "", "server": true
      },
      {
        "id": "http-errors",
        "name": "Refused web requests",
        "where": ["C:\\Windows\\System32\\LogFiles\\HTTPERR\\*.log"],
        "why": "Web requests Windows turned away before they reached a website.",
        "kind": "weblog", "tools": "both", "switch": "", "server": true
      },
      {
        "id": "apache-logs",
        "name": "Apache logs",
        "where": [
          "C:\\xampp\\apache\\logs\\*log*",
          "C:\\xampp\\php\\logs\\*log*",
          "C:\\wamp*\\logs\\*log*",
          "C:\\Apache*\\logs\\*log*",
          "C:\\Program Files*\\Apache*\\logs\\*log*",
          "C:\\Program Files*\\Apache Software Foundation\\Apache*\\logs\\*log*",
          "C:\\Program Files*\\Apache Group\\Apache*\\logs\\*log*"
        ],
        "why": "Every request to an Apache website, XAMPP and WAMP included; logs named in httpd.conf are looked for too.",
        "kind": "weblog", "tools": "both", "switch": "", "server": true
      },
      {
        "id": "nginx-logs",
        "name": "nginx logs",
        "where": [
          "C:\\nginx*\\logs\\*log*",
          "C:\\Program Files*\\nginx*\\logs\\*log*",
          "C:\\tools\\nginx*\\logs\\*log*"
        ],
        "why": "Every request to an nginx website; logs named in nginx.conf are looked for too.",
        "kind": "weblog", "tools": "both", "switch": "", "server": true
      },
      {
        "id": "tomcat-logs",
        "name": "Tomcat logs",
        "where": [
          "C:\\Tomcat*\\logs\\*log*",
          "C:\\apache-tomcat*\\logs\\*log*",
          "C:\\xampp\\tomcat\\logs\\*log*",
          "C:\\Program Files*\\Apache Software Foundation\\Tomcat*\\logs\\*",
          "C:\\Windows\\System32\\LogFiles\\Apache\\commons-daemon*.log"
        ],
        "why": "Requests to and errors from Java websites.",
        "kind": "weblog", "tools": "both", "switch": "", "server": true
      },
      {
        "id": "exchange-logs",
        "name": "Exchange web logs",
        "where": [
          "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\Logging\\HttpProxy\\*\\*.log",
          "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\Logging\\ECP\\Server\\*.log",
          "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\Logging\\ECP\\Activity\\*.log",
          "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\Logging\\OWA\\*.log",
          "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\Logging\\OWA\\*\\*.log",
          "C:\\Program Files\\Microsoft\\Exchange Server\\V15\\Logging\\OABGeneratorLog\\*.log"
        ],
        "why": "Requests to a mail server, where several well-known break-ins started.",
        "kind": "weblog", "tools": "both", "switch": "", "server": true
      },
      {
        "id": "web-pages",
        "name": "A listing of web pages with code in them",
        "where": ["Live\\web_pages.csv"],
        "why": "Names, sizes and times of the script pages of each website, because an added one can be a back door.",
        "kind": "live", "tools": "script", "switch": "", "server": true
      },
      {
        "id": "web-settings",
        "name": "Settings of web servers",
        "where": [
          "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config",
          "C:\\xampp\\apache\\conf\\httpd.conf",
          "C:\\wamp*\\bin\\apache\\*\\conf\\httpd.conf",
          "C:\\Apache*\\conf\\httpd.conf",
          "C:\\Program Files*\\Apache*\\conf\\httpd.conf",
          "C:\\Program Files*\\Apache Software Foundation\\Apache*\\conf\\httpd.conf",
          "C:\\Program Files*\\Apache Group\\Apache*\\conf\\httpd.conf",
          "C:\\nginx*\\conf\\nginx.conf",
          "C:\\Program Files*\\nginx*\\conf\\nginx.conf",
          "C:\\tools\\nginx*\\conf\\nginx.conf",
          "C:\\Program Files*\\Apache Software Foundation\\Tomcat*\\conf\\server.xml"
        ],
        "why": "Says which websites there are and where their logs go, but can hold passwords.",
        "kind": "", "tools": "both", "switch": "-tool-settings", "server": true
      }
    ]
  },
  {
    "id": "strange",
    "name": "Strange places",
    "question": "Were scripts or text files left where they do not belong?",
    "items": [
      {
        "id": "strange-files",
        "name": "Small text and script files in unusual folders",
        "where": [
          "C:\\*",
          "C:\\ProgramData\\*",
          "C:\\Users\\Public\\**",
          "C:\\PerfLogs\\*",
          "C:\\Windows\\Temp\\*",
          "C:\\Windows\\Tasks\\*",
          "C:\\Windows\\Debug\\*",
          "C:\\Windows\\System32\\spool\\drivers\\color\\*",
          "C:\\$Recycle.Bin\\*",
          "C:\\$Recycle.Bin\\*\\*",
          "C:\\Intel\\*",
          "C:\\Temp\\*"
        ],
        "why": "Attackers often leave tools, notes and output in these folders; only files up to 1 MB are taken, and deleted files are not.",
        "kind": "", "tools": "both", "switch": "", "server": false
      },
      {
        "id": "strange-scripts",
        "name": "Scripts in temporary folders",
        "where": ["C:\\Users\\*\\AppData\\Local\\Temp\\*"],
        "why": "A script in a temporary folder is often the first thing a bad download ran.",
        "kind": "", "tools": "both", "switch": "", "server": false
      }
    ]
  }
]
'@
#<<< targets.json

# How the check of what is still set to run judges, and the words it uses: a
# copy of persist.json, kept the same way.
#>>> persist.json
$script:PersistJson = @'
{
 "recentDays": 30,
 "show": 12,
 "words": {
  "title": "Still set to run on this machine",
  "first": "Look at first",
  "look": "Worth a look",
  "none": "Nothing stood out. That is not proof that nothing is there: it means that none of the places below had a sign this check knows.",
  "more": "and {n} more, in Live/persistence.csv in the zip",
  "advice": "Check with whoever looks after this machine before you turn anything off, and keep the zip first: turning something off changes the evidence. This tool has turned nothing off.",
  "looked": "Looked at:",
  "away": "Could not be read:",
  "part": "Part of {tool}, which is listed as a remote access program.",
  "offline": "It is turned off, so it does not run.",
  "ordinary": "",
  "running": "It is running now.",
  "connected": "It is running, and connected now to {to}.",
  "unchecked": "Its signature could not be checked.",
  "unsafe": "Its name has characters that are not safe to paste into a command. Turn it off by hand, in {tool}."
 },
 "signs": {
  "encoded": [4, true, "Its command is written in code, so that nobody can read what it does."],
  "fetches": [4, true, "Its command fetches something from the internet, or runs what it was sent."],
  "access": [4, true, "It runs when someone uses an accessibility button on the sign-in screen, before anybody has signed in."],
  "shell": [4, true, "It changes what Windows starts each time someone signs in."],
  "unlisted": [4, true, "It has been hidden from the ordinary list of scheduled tasks."],
  "copy": [4, true, "Its file has the name of a part of Windows, or one letter away from it, but it is not where Windows keeps that file."],
  "odd": [2, true, "It runs from a folder where programs do not belong."],
  "outside": [1, false, "It runs from outside the usual program folders."],
  "host": [1, false, "It uses a tool that comes with Windows to run a script or another file."],
  "startscript": [1, false, "It is a script, which is unusual for something that starts with the machine."],
  "window": [1, false, "It hides its own window."],
  "missing": [1, false, "The file it points to is not there any more."],
  "unsigned": [2, false, "The program is not signed, so who made it is not known."],
  "unsignedwindows": [1, false, "It sits in the Windows folder, where nearly everything is signed."],
  "driver": [1, false, "It is a driver, which has full control of the machine."],
  "hiddentask": [1, false, "The task is marked as hidden."],
  "fetchesinside": [2, false, "The script has a line that fetches something from the internet."],
  "debugger": [3, false, "It is started in place of another program, every time that one is opened."],
  "exit": [2, false, "It is started every time another program closes."],
  "everyprogram": [3, false, "It is loaded into other programs as they start."],
  "wmi": [3, false, "It runs by itself when something happens on the machine, and the ordinary lists of start-up items do not show it."],
  "bits": [3, false, "It runs when a background download finishes."],
  "logonscript": [2, false, "It is a script that runs each time this person signs in."],
  "profile": [3, false, "It is a script that runs every time anybody opens PowerShell."],
  "forced": [3, false, "This browser add-on was put there by a setting, and cannot be removed inside the browser. Work machines often have these; a home machine should not."],
  "forcedaway": [1, true, "It does not come from the browser's own store."],
  "replaces": [2, true, "It takes the place of a part of Windows, for this person only."],
  "package": [1, false, "It is loaded by the part of Windows that checks passwords, and it is not one that comes with Windows."],
  "remote": [3, false, "It lets someone see or control this machine from somewhere else. Is this one yours?"],
  "tunnel": [3, false, "It opens a way into this machine or its network from outside. Is this one yours?"],
  "commands": [4, true, "It lets another machine run commands on this one. Is this one yours?"],
  "newremote": [1, true, ""],
  "defenderoff": [4, true, "Microsoft Defender's real-time protection is turned off, so new files are not checked."],
  "excluded": [3, false, "Microsoft Defender has been told not to look at these."],
  "excludedodd": [1, true, "Some of them are places where unwanted programs are often put."],
  "rdp": [4, true, "Remote Desktop is on, and it shows the sign-in screen to anybody who can reach this machine before they have proved who they are."],
  "wdigest": [4, true, "Windows has been told to keep the passwords of people who sign in, in a form that can be read. It has been off by default since Windows 8.1."],
  "hiddenadmin": [4, true, "This account can do anything on the machine, and it is hidden from the sign-in screen or from lists of accounts."],
  "newadmin": [4, true, "This account can do anything on the machine, and it was made in the last 30 days. Is it one you know?"],
  "sshkeys": [3, false, "Whoever holds a key named in this file can sign in as an administrator over SSH, without a password. Do you know every one?"],
  "recent": [1, false, "It was set up in the last 30 days."]
 },
 "kinds": {
  "service": ["Service", "1) sc.exe config \"{name}\" start= disabled   2) sc.exe stop \"{name}\"", "the Services window (services.msc)"],
  "driver": ["Driver", "sc.exe config \"{name}\" start= disabled   (then restart)", "the Registry Editor"],
  "task": ["Scheduled task", "schtasks.exe /change /tn \"{name}\" /disable", "Task Scheduler (taskschd.msc)"],
  "run": ["Start-up entry", "reg.exe delete \"{where}\" /v \"{name}\"", "Task Manager, Startup apps"],
  "startup": ["Startup folder", "Move the file out of its folder: {where}", "File Explorer"],
  "winlogon": ["Sign-in program", "Put the ordinary value back: {usual}", "the Registry Editor"],
  "debugger": ["Program replaced", "reg.exe delete \"{where}\" /v {value}", "the Registry Editor"],
  "swapped": ["Program replaced", "sfc.exe /scannow   (it puts Windows' own files back)", "a repair of Windows"],
  "appinit": ["Loaded into programs", "Clear the value {value} in {where}", "the Registry Editor"],
  "package": ["Sign-in package", "Take the name out of {value} in {where}, then restart", "the Registry Editor"],
  "monitor": ["Printing add-on", "Ask whoever looks after the printers first. It is set in {where}", "the Registry Editor"],
  "helper": ["Network helper", "reg.exe delete \"{where}\" /v \"{name}\"", "the Registry Editor"],
  "timeprovider": ["Clock add-on", "reg.exe add \"{where}\" /v Enabled /t REG_DWORD /d 0", "the Registry Editor"],
  "activesetup": ["Set-up command", "reg.exe delete \"{where}\" /v StubPath", "the Registry Editor"],
  "logonscript": ["Sign-in script", "reg.exe delete \"{where}\" /v UserInitMprLogonScript", "the Registry Editor"],
  "com": ["Personal component", "reg.exe delete \"{where}\"", "the Registry Editor"],
  "wmi": ["WMI subscription", "In PowerShell as administrator, find it with   Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding   and pass the one that names it to   Remove-CimInstance", "PowerShell"],
  "bits": ["Background download", "bitsadmin.exe /cancel {value}", "PowerShell"],
  "policyscript": ["Policy script", "Take it out in the Group Policy editor (gpedit.msc). It is set in {where}", "the Group Policy editor (gpedit.msc)"],
  "profile": ["PowerShell profile", "Move the file out of its folder: {where}", "File Explorer"],
  "extension": ["Browser add-on", "reg.exe delete \"{where}\" /v \"{value}\"", "the Registry Editor"],
  "remote": ["Remote access program", "Uninstall it in Settings, Apps. To stop it until then, turn off its service or end it in Task Manager", "Settings, Apps"],
  "defender": ["Defender setting", "Windows Security, Virus & threat protection, Manage settings", "Windows Security"],
  "rdp": ["Remote Desktop", "Settings, System, Remote Desktop: turn it off, or turn on Network Level Authentication", "Settings"],
  "wdigest": ["Password setting", "reg.exe add \"{where}\" /v UseLogonCredential /t REG_DWORD /d 0", "the Registry Editor"],
  "account": ["Administrator account", "net.exe user \"{name}\" /active:no", "Computer Management (lusrmgr.msc)"],
  "sshkeys": ["SSH sign-in keys", "Open the file in Notepad as administrator and take out the lines you do not know: {where}", "Notepad"]
 },
 "folders": {
  "odd": ["^[^\\\\]+$", "^programdata\\\\[^\\\\]+$", "^users\\\\[^\\\\]+\\\\[^\\\\]+$", "^users\\\\public\\\\", "^users\\\\[^\\\\]+\\\\downloads\\\\", "^users\\\\[^\\\\]+\\\\appdata\\\\(?:local|locallow|roaming)\\\\[^\\\\]+$", "\\\\appdata\\\\local\\\\temp\\\\", "^\\$recycle\\.bin\\\\", "^(?:perflogs|temp|tmp|intel)\\\\", "^windows\\\\(?:temp|debug|fonts|tasks|tracing|media|cursors|web|addins|help)\\\\", "^windows\\\\system32\\\\(?:tasks|com\\\\dmp|spool\\\\drivers\\\\color)\\\\"],
  "windows": ["^windows\\\\"],
  "programs": ["^program files(?: \\(x86\\)| \\(arm\\))?\\\\", "^programdata\\\\microsoft\\\\windows defender\\\\"]
 },
 "accessibility": ["sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"],
 "windowsNames": ["svchost", "lsass", "csrss", "smss", "wininit", "winlogon", "services", "explorer", "taskhostw", "taskhost", "spoolsv", "dwm", "conhost", "rundll32", "dllhost", "sihost", "ctfmon", "taskmgr", "lsm", "fontdrvhost", "runtimebroker", "searchindexer", "userinit"],
 "lookAlikes": ["scvhost", "svhost", "svch0st", "svchosts", "svchost32", "svchosl", "svhosts", "lsas", "lsasss", "lsass32", "isass", "1sass", "csrs", "cssrs", "csrsss", "crss", "expl0rer", "explorers", "exploreer", "winlogin", "winlog0n", "winlogons", "taskh0st", "taskhosts", "rundl32", "rundll", "dllh0st", "dllhst", "spoolsvc", "sp00lsv", "services32", "servlces", "winint"],
 "hosts": ["powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "msbuild", "installutil", "regasm", "regsvcs", "python", "pythonw", "node", "wmic", "forfiles", "conhost", "msiexec", "bash", "wsl"],
 "inline": ["powershell", "pwsh", "cmd", "mshta", "wscript", "cscript"],
 "scripts": [".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".py", ".pyw", ".sct"],
 "patterns": {
  "encoded": "[-/]e(?:c|n[a-z]*)?\\s+[\\x22']?[a-z0-9+/=]{24,}|from-?base64",
  "fetches": "download(?:string|file|data)|invoke-(?:webrequest|restmethod|expression)|\\b(?:iwr|irm|iex)\\b|certutil[^|]*urlcache|bitsadmin[^|]*(?:transfer|addfile)|net\\.webclient|start-bitstransfer",
  "url": "\\bhttps?://",
  "window": "-w[a-z]*\\s+[\\x22']?(?:hidden|1\\b)",
  "profile": "download(?:string|file|data)|net\\.webclient|certutil[^|]*urlcache|from-?base64|start-bitstransfer",
  "tidy": "^\\s*(?:/[a-z:]+\\s+)*[\\x22']?(?:del|erase|rd|rmdir|exit|echo)\\b",
  "target": "([a-z]:\\\\[^\\x22'<>|,;*?]*?\\.(?:dll|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|py|pyw|sct|exe|ocx|cpl|jar|msi|inf|csproj|xml))(?:$|[^a-z0-9])"
 },
 "hide": [
  "((?:^|[\\s;&?\\x22'])[-/]{0,2}(?:p(?:ass(?:word|wd|phrase)?|wd)|token|[a-z_-]*key|secret|[a-z_-]*secret|auth[a-z_-]*|cred[a-z]*|connect(?:ion)?[-_]?string|pin|session)(?:\\s*[=:]\\s*|\\s+))(?:\\x22[^\\x22]*\\x22|'[^']*'|[^\\s;&\\x22']+)",
  "([?&](?:k|key|sig|code|token|t)=)[^\\s&\\x22']+",
  "(\\b[a-z][a-z0-9+.-]*://[^\\s/:@]+:)[^\\s/@]+",
  "((?:^|\\s)[-/]e(?:c|n[a-z]*)?\\s+[\\x22']?)[a-z0-9+/=]{24,}",
  "((?:^|\\s)-(?:u|user)\\s+[^\\s:]+:)\\S+"
 ],
 "known": {
  "packages": ["kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "negoexts", "livessp", "scecli", "rassfm", "sspicli", "kdcsvc", "msapsspc", "msnsspc", "digest", "msoidssp", "credssp"],
  "wmi": ["SCM Event Log Consumer", "NTEventLogEventConsumer", "BVTConsumer", "BVTFilter"],
  "stores": ["^https://clients2\\.google\\.com/service/update2/crx", "^https://edge\\.microsoft\\.com/extensionwebstorebase/"]
 },
 "tools": [
  {"name": "AnyDesk", "kind": "remote", "exe": ["anydesk*"], "app": ["AnyDesk*"]},
  {"name": "TeamViewer", "kind": "remote", "exe": ["teamviewer*", "tv_w32", "tv_x64"], "app": ["TeamViewer*"]},
  {"name": "ScreenConnect", "kind": "remote", "exe": ["screenconnect*", "connectwisecontrol*"], "app": ["ScreenConnect*", "ConnectWise Control*"]},
  {"name": "Splashtop", "kind": "remote", "exe": ["srservice", "srmanager", "sragent", "srserver", "sslaunch", "splashtop*"], "app": ["Splashtop*"]},
  {"name": "RustDesk", "kind": "remote", "exe": ["rustdesk*"], "app": ["RustDesk*"]},
  {"name": "HopToDesk", "kind": "remote", "exe": ["hoptodesk*"], "app": ["HopToDesk*"]},
  {"name": "Atera", "kind": "remote", "exe": ["ateraagent*", "agentpackage*"], "app": ["Atera*"]},
  {"name": "SimpleHelp", "kind": "remote", "exe": ["simpleservice", "remote access", "simplehelp*", "remote accesswinlauncher"], "app": ["SimpleHelp*", "Remote Access *"]},
  {"name": "MeshCentral agent", "kind": "remote", "exe": ["meshagent*"], "app": ["Mesh Agent*", "MeshCentral*"]},
  {"name": "NetSupport", "kind": "remote", "exe": ["client32", "nsm*client", "pcictlui"], "app": ["NetSupport*"]},
  {"name": "LogMeIn", "kind": "remote", "exe": ["logmein*", "lmi_rescue*", "lmiguardiansvc", "ramaint"], "app": ["LogMeIn*"]},
  {"name": "GoToAssist or GoTo Resolve", "kind": "remote", "exe": ["gotoassist*", "g2ax*", "g2a_*", "gotoresolve*", "goto resolve*", "goto-resolve*"], "app": ["GoToAssist*", "GoTo Resolve*", "GoTo Opener*"]},
  {"name": "Level", "kind": "remote", "exe": ["level-windows*"], "app": ["Level"]},
  {"name": "Action1", "kind": "remote", "exe": ["action1_agent", "action1_*"], "app": ["Action1*"]},
  {"name": "Zoho Assist", "kind": "remote", "exe": ["za_connect", "zaservice", "zohours*", "zohomeeting", "zoho assist*"], "app": ["Zoho Assist*"]},
  {"name": "UltraViewer", "kind": "remote", "exe": ["ultraviewer*"], "app": ["UltraViewer*"]},
  {"name": "DWAgent", "kind": "remote", "exe": ["dwagent*", "dwagsvc*"], "app": ["DWAgent*"]},
  {"name": "Remote Utilities", "kind": "remote", "exe": ["rutserv", "rfusclient", "rutview"], "app": ["Remote Utilities*", "Remote Manipulator System*"]},
  {"name": "Ammyy Admin", "kind": "remote", "exe": ["aa_v3*", "ammyy*"], "app": ["Ammyy Admin*"]},
  {"name": "Supremo", "kind": "remote", "exe": ["supremo*"], "app": ["Supremo*"]},
  {"name": "VNC", "kind": "remote", "exe": ["winvnc*", "vncserver*", "tvnserver", "tvnviewer", "uvnc_service"], "app": ["TightVNC*", "UltraVNC*", "RealVNC*", "VNC Server*", "TigerVNC*"]},
  {"name": "Chrome Remote Desktop", "kind": "remote", "exe": ["remoting_host", "remoting_desktop*"], "app": ["Chrome Remote Desktop Host*"]},
  {"name": "Syncro", "kind": "remote", "exe": ["syncro*"], "app": ["Syncro*"]},
  {"name": "Pulseway", "kind": "remote", "exe": ["pcmonitorsrv", "pulseway*"], "app": ["Pulseway*"]},
  {"name": "NinjaOne", "kind": "remote", "exe": ["ninjarmmagent*", "ncstreamer*"], "app": ["NinjaRMM*", "NinjaOne*"]},
  {"name": "Tactical RMM", "kind": "remote", "exe": ["tacticalrmm*", "tacticalagent*"], "app": ["Tactical RMM*", "Tactical Agent*"]},
  {"name": "FleetDeck", "kind": "remote", "exe": ["fleetdeck*"], "app": ["FleetDeck*"]},
  {"name": "Radmin", "kind": "remote", "exe": ["rserver3", "radmin*"], "app": ["Radmin*"]},
  {"name": "LiteManager", "kind": "remote", "exe": ["romserver", "romfusclient"], "app": ["LiteManager*"]},
  {"name": "AeroAdmin", "kind": "remote", "exe": ["aeroadmin*"], "app": ["AeroAdmin*"]},
  {"name": "AweSun", "kind": "remote", "exe": ["awesun*", "sunloginclient*"], "app": ["AweSun*", "Sunlogin*"]},
  {"name": "ToDesk", "kind": "remote", "exe": ["todesk*"], "app": ["ToDesk*"]},
  {"name": "Getscreen.me", "kind": "remote", "exe": ["getscreen*"], "app": ["Getscreen*"]},
  {"name": "ISL Online", "kind": "remote", "exe": ["isllight*", "islalwayson*", "isl_*"], "app": ["ISL *"]},
  {"name": "RemotePC", "kind": "remote", "exe": ["remotepc*", "rpcsuite*"], "app": ["RemotePC*"]},
  {"name": "SuperOps", "kind": "remote", "exe": ["superops*"], "app": ["SuperOps*"]},
  {"name": "PDQ Connect", "kind": "remote", "exe": ["pdq-connect-agent*", "pdqconnectagent*"], "app": ["PDQ Connect*"]},
  {"name": "Datto RMM", "kind": "remote", "exe": ["cagservice", "aemagent"], "app": ["Datto RMM*", "CentraStage*"]},
  {"name": "Parsec", "kind": "remote", "exe": ["parsecd", "pservice"], "app": ["Parsec*"]},
  {"name": "NoMachine", "kind": "remote", "exe": ["nxservice*", "nxserver*", "nxd", "nxplayer*"], "app": ["NoMachine*"]},
  {"name": "ConnectWise Automate", "kind": "remote", "exe": ["ltsvc", "ltsvcmon", "lttray"], "app": ["ConnectWise Automate*", "LabTech*"]},
  {"name": "N-able", "kind": "remote", "exe": ["basupsrvc", "basupsrvcupdater", "winagent", "ncentralagent*"], "app": ["N-able*", "Take Control Agent*", "Windows Agent"]},
  {"name": "Kaseya", "kind": "remote", "exe": ["agentmon", "kaseya*"], "app": ["Kaseya*"]},
  {"name": "BeyondTrust Remote Support", "kind": "remote", "exe": ["bomgar-*", "sra-pin*"], "app": ["Bomgar*", "BeyondTrust Remote Support*"]},
  {"name": "DameWare", "kind": "remote", "exe": ["dwrcs", "dwrcst"], "app": ["DameWare*"]},
  {"name": "Quick Assist", "kind": "remote", "exe": ["quickassist"], "app": []},
  {"name": "OpenSSH server", "kind": "remote", "exe": ["sshd"], "app": []},
  {"name": "PsExec service", "kind": "commands", "exe": ["psexesvc", "remcomsvc", "paexec-*", "csexecsvc"], "app": []},
  {"name": "ngrok", "kind": "tunnel", "exe": ["ngrok*"], "app": ["ngrok*"]},
  {"name": "Cloudflare Tunnel", "kind": "tunnel", "exe": ["cloudflared*"], "app": ["cloudflared*"]},
  {"name": "Tailscale", "kind": "tunnel", "exe": ["tailscaled", "tailscale-ipn"], "app": ["Tailscale*"]},
  {"name": "ZeroTier", "kind": "tunnel", "exe": ["zerotier*"], "app": ["ZeroTier*"]},
  {"name": "chisel", "kind": "tunnel", "exe": ["chisel*"], "app": []},
  {"name": "frp", "kind": "tunnel", "exe": ["frpc*", "frps*"], "app": []},
  {"name": "ligolo", "kind": "tunnel", "exe": ["ligolo*"], "app": []},
  {"name": "Localtonet", "kind": "tunnel", "exe": ["localtonet*"], "app": ["Localtonet*"]},
  {"name": "playit.gg", "kind": "tunnel", "exe": ["playit*"], "app": ["playit*"]},
  {"name": "Dev Tunnels", "kind": "tunnel", "exe": ["devtunnel*"], "app": []},
  {"name": "rathole", "kind": "tunnel", "exe": ["rathole*"], "app": []},
  {"name": "gost", "kind": "tunnel", "exe": ["gost"], "app": []},
  {"name": "bore", "kind": "tunnel", "exe": ["bore"], "app": []}
 ]
}
'@
#<<< persist.json

#>>> banner.txt
$script:Banner = @'
                                                     |\
  _____ ____      ___        ___                     | \
 |_   _|  _ \    / \ \      / / |                    |  \
   | | | |_) |  / _ \ \ /\ / /| |              ______|___\__
   | | |  _ <  / ___ \ V  V / | |___           \            /
 ~~|_|~|_| \_\/_/   \_\_/\_/  |_____|~~~~~~~~~~~\__________/~~~~~
                                    \_#_#_#_#_#_#_/    ><>
                                      \#_#_#_#_#/  ><>
'@
#<<< banner.txt

# A 32-bit PowerShell on 64-bit Windows is shown SysWOW64 in place of
# System32. "Sysnative" is the way round that.
$script:Wow64 = [System.Environment]::Is64BitOperatingSystem -and -not [System.Environment]::Is64BitProcess
$script:SysRoot = [string]$env:SystemRoot
$script:System32 = [System.IO.Path]::Combine($script:SysRoot, 'System32')
if ($script:Wow64) { $script:System32 = [System.IO.Path]::Combine($script:SysRoot, 'Sysnative') }

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

function Reset-Collection {
    $script:Files.Clear()
    $script:Errors.Clear()
    $script:Notes.Clear()
    $script:NotCollected.Clear()
    $script:ListFailed = @{}
    $script:Listing = $null
    $script:HiveNote = $false
    $script:ProcNames = @{}
    $script:Unread = 0
    $script:Seen = @{}
    $script:Tried = @{}
    $script:Picked = @{}
    $script:NameCache = @{}
    $script:WebConf = $null
    $script:OwnDisks = @{}
    $script:FoundPrograms = @{}
    Set-Look 'other'
}

function Get-InnerError($Err) {
    $ex = $null
    if ($Err -is [System.Management.Automation.ErrorRecord]) { $ex = $Err.Exception }
    elseif ($Err -is [System.Exception]) { $ex = $Err }
    if ($null -eq $ex) { return $null }
    while ($null -ne $ex.InnerException) { $ex = $ex.InnerException }
    return $ex
}

# The plain message of an error, on one line.
function Get-ErrText($Err) {
    if ($null -eq $Err) { return '' }
    $ex = Get-InnerError $Err
    $msg = ''
    if ($null -ne $ex) { $msg = [string]$ex.Message } else { $msg = [string]$Err }
    return ($msg -replace '\s+', ' ').Trim()
}

function Test-NotFound($Err) {
    $ex = Get-InnerError $Err
    return ($ex -is [System.IO.FileNotFoundException]) -or ($ex -is [System.IO.DirectoryNotFoundException])
}

# Windows refused the file because a security product says it is, or was,
# malware (ERROR_VIRUS_INFECTED 225, ERROR_VIRUS_DELETED 226).
function Test-Malware($Err) {
    $ex = Get-InnerError $Err
    if ($null -eq $ex) { return $false }
    $code = $ex.HResult
    if ($ex -is [System.ComponentModel.Win32Exception]) { $code = $ex.NativeErrorCode }
    return (@(225, 226, -2147024671, -2147024670) -contains $code)
}

function Test-Elevated {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object System.Security.Principal.WindowsPrincipal($id)
        return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# A time as ISO 8601 UTC. Empty for nothing and for the 1601 "never" value.
function Format-Utc($Value) {
    if ($null -eq $Value) { return '' }
    try {
        $d = [datetime]$Value
        # Only the "never" value itself (in any time zone) is dropped. Any other
        # odd date is kept: it can be a sign that somebody changed it.
        if ($d.Ticks -lt $script:NeverTicks) { return '' }
        return $d.ToUniversalTime().ToString($script:TimeFormat, $script:Inv)
    } catch { return '' }
}

# The registration date of a task is free text. One with no time zone is in
# this machine's local time. Text that is not a date is kept as it is.
function Format-TaskDate([string]$Text) {
    if ($Text -eq '') { return '' }
    $d = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]'AssumeLocal, AdjustToUniversal'
    if ([datetime]::TryParse($Text, $script:Inv, $styles, [ref]$d)) { return Format-Utc $d }
    return $Text
}

# Windows gives 30 November 1999 (or a day in 1899) for a task that never ran.
function Format-TaskRun($Value) {
    if ($Value -isnot [datetime]) { return '' }
    if ($Value.Year -lt 1900 -or $Value.Date -eq (New-Object System.DateTime(1999, 11, 30))) { return '' }
    return Format-Utc $Value
}

# One CSV field: lists are joined with "; ", times are UTC, quoting as RFC 4180.
function ConvertTo-CsvField($Value) {
    if ($null -eq $Value) { return '' }
    $s = ''
    try {
        if ($Value -is [string]) { $s = $Value }
        elseif ($Value -is [datetime]) { $s = Format-Utc $Value }
        elseif ($Value -is [bool]) { if ($Value) { $s = 'True' } else { $s = 'False' } }
        elseif ($Value -is [System.Collections.IEnumerable]) {
            $parts = foreach ($v in $Value) { [string]$v }
            $s = @($parts) -join '; '
        }
        else { $s = [string]$Value }
    } catch { $s = '' }     # one value that will not turn into text must not lose the table
    if ($null -eq $s) { $s = '' }
    if ($s.IndexOf([char]0) -ge 0) { $s = $s.Replace([string][char]0, '') }
    $edge = $s.Length -gt 0 -and ($s[0] -eq ' ' -or $s[$s.Length - 1] -eq ' ')
    if ($edge -or $s.IndexOfAny($script:CsvSpecial) -ge 0) { return '"' + $s.Replace('"', '""') + '"' }
    return $s
}

# One JSON string. Written by hand so the output is the same in every
# PowerShell version; anything outside printable ASCII becomes \uXXXX.
function ConvertTo-JsonText([string]$Text) {
    if ($null -eq $Text) { return '""' }
    $s = $Text.Replace('\', '\\').Replace('"', '\"')
    if ($s -cmatch '[^\x20-\x7E]') {
        $sb = New-Object System.Text.StringBuilder
        foreach ($ch in $s.ToCharArray()) {
            $c = [int]$ch
            if ($c -ge 32 -and $c -le 126) { [void]$sb.Append($ch) }
            elseif ($c -eq 10) { [void]$sb.Append('\n') }
            elseif ($c -eq 13) { [void]$sb.Append('\r') }
            elseif ($c -eq 9) { [void]$sb.Append('\t') }
            else { [void]$sb.Append('\u'); [void]$sb.Append($c.ToString('x4', $script:Inv)) }
        }
        $s = $sb.ToString()
    }
    return '"' + $s + '"'
}

function Add-CollectionError([string]$Step, [string]$Target, [string]$Message) {
    [void]$script:Errors.Add(@{ Step = $Step; Target = $Target; Message = $Message })
}

function Add-CollectionFile([string]$Path, [string]$Source, [long]$Size, [string]$Sha256, [string]$Method, [string]$Note, [string]$ModifiedUtc) {
    [void]$script:Files.Add(@{
            Path = $Path.Replace('\', '/'); Source = $Source; Size = $Size; Sha256 = $Sha256
            Method = $Method; Note = $Note; ModifiedUtc = $ModifiedUtc
        })
}

# Paths over 260 characters need the \\?\ prefix in Windows PowerShell 5.1.
function Get-LongPath([string]$Path) {
    if ($Path.Length -ge 240 -and $Path -match '^[A-Za-z]:\\') { return '\\?\' + $Path }
    return $Path
}

# Undo the System32 redirection when this is a 32-bit PowerShell.
function Get-ReadPath([string]$Path) {
    if ($script:Wow64 -and $script:IsLiveRoot) {
        $sys = [System.IO.Path]::Combine($script:SysRoot, 'System32')
        if ($Path.Length -gt $sys.Length -and $Path.StartsWith($sys + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            return $script:System32 + $Path.Substring($sys.Length)
        }
    }
    return $Path
}

function Get-FileSha256([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = New-Object System.IO.FileStream((Get-LongPath $Path), [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try { $hash = $sha.ComputeHash($fs) } finally { $fs.Dispose(); $sha.Dispose() }
    return ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
}

# Runs a console program and returns its exit code and output. Used instead
# of calling it directly so that text on its error stream is never turned
# into a PowerShell error.
function Invoke-Native([string]$Exe, [string]$Arguments, [int]$TimeoutSec = 600) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    try {
        # Both streams are read in the background so a full pipe cannot stall the program.
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutSec * 1000)) {
            try { $p.Kill() } catch { }
            throw ('{0} did not finish within {1} seconds' -f [System.IO.Path]::GetFileName($Exe), $TimeoutSec)
        }
        $p.WaitForExit()
        return @{ ExitCode = $p.ExitCode; StdOut = [string]$outTask.Result; StdErr = [string]$errTask.Result }
    } finally { $p.Dispose() }
}

function Get-LastLine([string]$Text) {
    $lines = @($Text -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    if ($lines.Count -eq 0) { return '' }
    return $lines[$lines.Count - 1]
}

# Runs one step. Whatever goes wrong inside is written to the manifest and
# the next step still runs.
function Invoke-Step([string]$Name, [scriptblock]$Action, [switch]$Silent) {
    if (-not $Silent) { Write-Host ('  ' + $Name) }
    try { & $Action }
    catch {
        $msg = Get-ErrText $_
        # Several sources only answer an administrator, and say so in different ways.
        if (-not $script:Elevated) { $msg += ' (this run was not elevated)' }
        Add-CollectionError $Name '' $msg
    }
}

# Some commands return most of their results and complain about the rest.
# Those complaints are kept (the first few) without losing the results.
function Add-PartialErrors([string]$Step, $ErrorList) {
    $n = 0
    foreach ($e in @($ErrorList)) {
        if ($null -eq $e) { continue }
        $n++
        if ($n -le 5) { Add-CollectionError $Step '' (Get-ErrText $e) }
    }
    if ($n -gt 5) { Add-CollectionError $Step '' ('and {0} more errors of the same kind' -f ($n - 5)) }
}

function Register-LiveFile([string]$File, [string]$Source) {
    $path = [System.IO.Path]::Combine($script:LiveDir, $File)
    $len = (New-Object System.IO.FileInfo($path)).Length
    Add-CollectionFile ('Live/' + $File) $Source $len (Get-FileSha256 $path) 'generated' '' ''
}

# Writes rows as a CSV file under Live\. The header is always written, so an
# empty table still says "this was looked at and there was nothing".
function Save-Table {
    param([string]$File, [string[]]$Columns, $Rows, [string]$Source)
    $path = [System.IO.Path]::Combine($script:LiveDir, $File)
    $done = $false
    $w = New-Object System.IO.StreamWriter($path, $false, $script:Utf8)
    try {
        $w.WriteLine($Columns -join ',')
        foreach ($r in @($Rows)) {
            if ($null -eq $r) { continue }
            $vals = foreach ($c in $Columns) { ConvertTo-CsvField $r.$c }
            $w.WriteLine(@($vals) -join ',')
        }
        $done = $true
    } finally {
        $w.Dispose()
        # A half-written table is removed: every file in the collection is in the manifest.
        if (-not $done) { Remove-PartialFile $path }
    }
    Register-LiveFile $File $Source
}

function Save-Text([string]$File, [string]$Text, [string]$Source) {
    [System.IO.File]::WriteAllText([System.IO.Path]::Combine($script:LiveDir, $File), $Text, $script:Utf8)
    Register-LiveFile $File $Source
}

# Before the manifest is written: a file that is in the collection folder but
# was never recorded (a step failed between writing and recording it) is
# removed, so the manifest and the zip always agree.
function Remove-Unrecorded {
    $known = @{}
    foreach ($f in $script:Files) { $known[$f.Path] = $true }
    $base = $script:Stage.TrimEnd('\')
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($base)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try {
            $di = New-Object System.IO.DirectoryInfo((Get-LongPath $dir))
            foreach ($d in $di.GetDirectories()) { $stack.Push($dir + '\' + $d.Name) }
            foreach ($f in $di.GetFiles()) {
                $full = $dir + '\' + $f.Name
                $name = $full.Substring($base.Length + 1).Replace('\', '/')
                if ($name -ne 'collection.json' -and -not $known.ContainsKey($name)) {
                    Remove-PartialFile $full
                    Add-CollectionError 'collection' $name 'written but not recorded, so it was removed from the collection'
                }
            }
        } catch { }
    }
}

# --- registry, read through .NET so both the 64-bit and 32-bit views can be
# --- read whatever kind of PowerShell this is

function Open-BaseKey([string]$Hive, [string]$View) {
    return [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]$Hive, [Microsoft.Win32.RegistryView]$View)
}

function Open-SubKey($Key, [string]$Path) {
    try { return $Key.OpenSubKey($Path) } catch { return $null }
}

# A registry value as text, with %VARIABLES% left as they are stored.
function Get-RegText($Key, [string]$Name) {
    $v = $null
    try { $v = $Key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } catch { return '' }
    if ($null -eq $v) { return '' }
    if ($v -is [byte[]]) { return [System.BitConverter]::ToString($v) }
    if ($v -is [string[]]) { return ($v -join '; ') }
    return [string]$v
}

function Get-RegistryViews {
    if ([System.Environment]::Is64BitOperatingSystem) { return @('Registry64', 'Registry32') }
    return @('Default')
}

function Resolve-Sid([string]$Sid) {
    if ($script:SidNames.ContainsKey($Sid)) { return $script:SidNames[$Sid] }
    $name = ''
    try { $name = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
    $script:SidNames[$Sid] = $name
    return $name
}

# The user hives that are loaded right now (HKEY_USERS\<SID>).
function Get-LoadedUserSids {
    $hku = Open-BaseKey 'Users' 'Default'
    try { return @($hku.GetSubKeyNames() | Where-Object { $_ -match '^S-1-' -and $_ -notmatch '_Classes$' }) }
    finally { $hku.Dispose() }
}

# User profiles known to Windows: SID and folder.
function Get-UserProfiles {
    $list = New-Object System.Collections.ArrayList
    $lm = Open-BaseKey 'LocalMachine' $(if ([System.Environment]::Is64BitOperatingSystem) { 'Registry64' } else { 'Default' })
    try {
        $pl = Open-SubKey $lm 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        if ($null -eq $pl) { return $list }
        try {
            foreach ($sid in $pl.GetSubKeyNames()) {
                $k = Open-SubKey $pl $sid
                if ($null -eq $k) { continue }
                try {
                    $path = [string]$k.GetValue('ProfileImagePath', '')
                    if ($path -ne '') { [void]$list.Add(@{ Sid = $sid; Path = $path.TrimEnd('\') }) }
                } finally { $k.Dispose() }
            }
        } finally { $pl.Dispose() }
    } finally { $lm.Dispose() }
    return $list
}

# ---------------------------------------------------------------------------
# Live data
# ---------------------------------------------------------------------------

function Add-RunValues($Rows, $BaseKey, [string]$SubKey, [string]$Label, [string]$User) {
    $k = Open-SubKey $BaseKey $SubKey
    if ($null -eq $k) { return }
    try {
        foreach ($n in $k.GetValueNames()) {
            [void]$Rows.Add([pscustomobject]@{ Type = 'Registry'; Location = $Label; User = $User; Name = $n; Command = (Get-RegText $k $n); Modified = '' })
        }
    } finally { $k.Dispose() }
}

function Add-StartupFolder($Rows, [string]$Folder, [string]$User, $Shell) {
    $items = $null
    try { $items = (New-Object System.IO.DirectoryInfo($Folder)).GetFiles() } catch { return }
    foreach ($f in $items) {
        if ($f.Name -eq 'desktop.ini') { continue }
        $cmd = $f.FullName
        if ($null -ne $Shell -and $f.Extension -eq '.lnk') {
            # Reading a shortcut through the shell does not change it.
            try { $lnk = $Shell.CreateShortcut($f.FullName); $cmd = ('{0} {1}' -f $lnk.TargetPath, $lnk.Arguments).Trim() } catch { }
        }
        [void]$Rows.Add([pscustomobject]@{ Type = 'StartupFolder'; Location = $Folder; User = $User; Name = $f.Name; Command = $cmd; Modified = $f.LastWriteTimeUtc })
    }
}

function Invoke-LiveCollection {
    Write-Host 'Live data:'

    Invoke-Step 'System information and time zone' {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem
        $serial = ''
        try { $serial = [string](Get-CimInstance -ClassName Win32_BIOS).SerialNumber } catch { }
        $tz = [System.TimeZoneInfo]::Local
        $now = Get-Date
        $row = [pscustomobject]@{
            HostName = $env:COMPUTERNAME; Domain = $cs.Domain; PartOfDomain = $cs.PartOfDomain
            Manufacturer = $cs.Manufacturer; Model = $cs.Model; SerialNumber = $serial
            OSName = $os.Caption; OSVersion = $os.Version; OSBuild = $os.BuildNumber; OSArchitecture = $os.OSArchitecture
            InstallDate = $os.InstallDate; LastBootUpTime = $os.LastBootUpTime; WindowsDirectory = $os.WindowsDirectory
            TimeZoneId = $tz.Id; TimeZoneName = $tz.DisplayName
            UtcOffsetMinutes = [int]$tz.GetUtcOffset($now).TotalMinutes; DaylightSavingNow = $tz.IsDaylightSavingTime($now)
            CollectedUtc = $now; CollectedLocal = $now.ToString('yyyy-MM-ddTHH:mm:ss', $script:Inv)
            CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            Elevated = $script:Elevated; PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        }
        $cols = 'HostName', 'Domain', 'PartOfDomain', 'Manufacturer', 'Model', 'SerialNumber', 'OSName', 'OSVersion', 'OSBuild',
        'OSArchitecture', 'InstallDate', 'LastBootUpTime', 'WindowsDirectory', 'TimeZoneId', 'TimeZoneName', 'UtcOffsetMinutes',
        'DaylightSavingNow', 'CollectedUtc', 'CollectedLocal', 'CurrentUser', 'Elevated', 'PowerShellVersion'
        Save-Table -File 'system.csv' -Columns $cols -Rows @($row) -Source 'Win32_OperatingSystem, Win32_ComputerSystem, Win32_BIOS, time zone'
    }

    Invoke-Step 'Processes' {
        $rows = New-Object System.Collections.ArrayList
        foreach ($p in @(Get-CimInstance -ClassName Win32_Process)) {
            $owner = ''
            try {
                $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
                if ($null -ne $o -and $o.ReturnValue -eq 0) { $owner = ('{0}\{1}' -f $o.Domain, $o.User) }
            } catch { }
            $script:ProcNames[[string]$p.ProcessId] = [string]$p.Name
            [void]$rows.Add([pscustomobject]@{
                    ProcessId = $p.ProcessId; ParentProcessId = $p.ParentProcessId; Name = $p.Name
                    ExecutablePath = $p.ExecutablePath; CommandLine = $p.CommandLine; StartTime = $p.CreationDate
                    Owner = $owner; SessionId = $p.SessionId
                })
        }
        $cols = 'ProcessId', 'ParentProcessId', 'Name', 'ExecutablePath', 'CommandLine', 'StartTime', 'Owner', 'SessionId'
        Save-Table -File 'processes.csv' -Columns $cols -Rows $rows -Source 'Win32_Process'
    }

    Invoke-Step 'TCP connections and UDP listeners' {
        if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
            $e1 = $null; $e2 = $null
            $tcp = foreach ($c in @(Get-NetTCPConnection -ErrorAction SilentlyContinue -ErrorVariable e1)) {
                [pscustomobject]@{
                    LocalAddress = $c.LocalAddress; LocalPort = $c.LocalPort; RemoteAddress = $c.RemoteAddress; RemotePort = $c.RemotePort
                    State = [string]$c.State; OwningProcess = $c.OwningProcess; ProcessName = $script:ProcNames[[string]$c.OwningProcess]
                    CreationTime = $c.CreationTime
                }
            }
            $cols = 'LocalAddress', 'LocalPort', 'RemoteAddress', 'RemotePort', 'State', 'OwningProcess', 'ProcessName', 'CreationTime'
            Save-Table -File 'tcp_connections.csv' -Columns $cols -Rows $tcp -Source 'Get-NetTCPConnection'
            Add-PartialErrors 'TCP connections' $e1
            $udp = foreach ($c in @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue -ErrorVariable e2)) {
                [pscustomobject]@{
                    LocalAddress = $c.LocalAddress; LocalPort = $c.LocalPort; OwningProcess = $c.OwningProcess
                    ProcessName = $script:ProcNames[[string]$c.OwningProcess]; CreationTime = $c.CreationTime
                }
            }
            $cols = 'LocalAddress', 'LocalPort', 'OwningProcess', 'ProcessName', 'CreationTime'
            Save-Table -File 'udp_listeners.csv' -Columns $cols -Rows $udp -Source 'Get-NetUDPEndpoint'
            Add-PartialErrors 'UDP listeners' $e2
        } else {
            # Older systems without the NetTCPIP commands.
            $r = Invoke-Native ([System.IO.Path]::Combine($script:System32, 'netstat.exe')) '-ano' 120
            Save-Text 'netstat.txt' $r.StdOut 'netstat.exe -ano'
        }
    }

    Invoke-Step 'Signed-in sessions' {
        $quser = [System.IO.Path]::Combine($script:System32, 'quser.exe')
        if (-not [System.IO.File]::Exists($quser)) { throw 'quser.exe is not on this system (it is missing from Home editions)' }
        $r = Invoke-Native $quser '' 60
        $text = $r.StdOut
        if ($text.Trim() -eq '') { $text = $r.StdErr }
        Save-Text 'sessions.txt' $text 'quser.exe (times are local time)'
    }

    Invoke-Step 'Services' {
        $rows = foreach ($s in @(Get-CimInstance -ClassName Win32_Service)) {
            [pscustomobject]@{
                Name = $s.Name; DisplayName = $s.DisplayName; State = $s.State; StartMode = $s.StartMode
                PathName = $s.PathName; StartName = $s.StartName; ProcessId = $s.ProcessId; Description = $s.Description
            }
        }
        $cols = 'Name', 'DisplayName', 'State', 'StartMode', 'PathName', 'StartName', 'ProcessId', 'Description'
        Save-Table -File 'services.csv' -Columns $cols -Rows $rows -Source 'Win32_Service'
    }

    Invoke-Step 'Scheduled tasks' {
        if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
            $e1 = $null
            $rows = foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue -ErrorVariable e1)) {
                $info = $null
                try { $info = $t | Get-ScheduledTaskInfo -ErrorAction Stop } catch { }
                $actions = foreach ($a in @($t.Actions)) {
                    if ($null -eq $a) { continue }
                    if ($a.Execute) { ('{0} {1}' -f $a.Execute, $a.Arguments).Trim() }
                    elseif ($a.ClassId) { ('COM handler {0} {1}' -f $a.ClassId, $a.Data).Trim() }
                    else { [string]$a.CimClass.CimClassName }
                }
                $runAs = [string]$t.Principal.UserId
                if ($runAs -eq '') { $runAs = [string]$t.Principal.GroupId }
                [pscustomobject]@{
                    TaskName = $t.TaskName; TaskPath = $t.TaskPath; State = [string]$t.State; Actions = (@($actions) -join ' | ')
                    RunAs = $runAs; RunLevel = [string]$t.Principal.RunLevel; Author = $t.Author; Registered = (Format-TaskDate ([string]$t.Date))
                    LastRunTime = $(if ($info) { Format-TaskRun $info.LastRunTime }); LastTaskResult = $(if ($info) { $info.LastTaskResult })
                    NextRunTime = $(if ($info) { $info.NextRunTime }); Description = $t.Description
                }
            }
            $cols = 'TaskName', 'TaskPath', 'State', 'Actions', 'RunAs', 'RunLevel', 'Author', 'Registered', 'LastRunTime', 'LastTaskResult', 'NextRunTime', 'Description'
            Save-Table -File 'scheduled_tasks.csv' -Columns $cols -Rows $rows -Source 'Get-ScheduledTask, Get-ScheduledTaskInfo'
            Add-PartialErrors 'Scheduled tasks' $e1
        } else {
            $r = Invoke-Native ([System.IO.Path]::Combine($script:System32, 'schtasks.exe')) '/query /fo csv /v' 300
            Save-Text 'scheduled_tasks.csv' $r.StdOut 'schtasks.exe /query /fo csv /v (times are local time)'
        }
    }

    Invoke-Step 'Autoruns (Run keys, startup folders, Winlogon)' {
        $rows = New-Object System.Collections.ArrayList
        $runKeys = 'Run', 'RunOnce', 'RunOnceEx', 'Policies\Explorer\Run'
        foreach ($view in Get-RegistryViews) {
            $lm = Open-BaseKey 'LocalMachine' $view
            try {
                $soft = 'SOFTWARE'
                $label = 'HKLM\SOFTWARE'
                if ($view -eq 'Registry32') { $label = 'HKLM\SOFTWARE\WOW6432Node' }
                foreach ($rk in $runKeys) {
                    Add-RunValues $rows $lm ($soft + '\Microsoft\Windows\CurrentVersion\' + $rk) ($label + '\Microsoft\Windows\CurrentVersion\' + $rk) ''
                }
                $wl = Open-SubKey $lm ($soft + '\Microsoft\Windows NT\CurrentVersion\Winlogon')
                if ($null -ne $wl) {
                    try {
                        foreach ($n in 'Shell', 'Userinit', 'Taskman', 'AppSetup') {
                            $v = Get-RegText $wl $n
                            if ($v -ne '') { [void]$rows.Add([pscustomobject]@{ Type = 'Winlogon'; Location = ($label + '\Microsoft\Windows NT\CurrentVersion\Winlogon'); User = ''; Name = $n; Command = $v; Modified = '' }) }
                        }
                    } finally { $wl.Dispose() }
                }
            } finally { $lm.Dispose() }
        }
        $hku = Open-BaseKey 'Users' 'Default'
        try {
            foreach ($sid in Get-LoadedUserSids) {
                $who = Resolve-Sid $sid
                if ($who -eq '') { $who = $sid }
                foreach ($node in '', 'WOW6432Node\') {
                    foreach ($rk in $runKeys) {
                        $sub = 'Software\' + $node + 'Microsoft\Windows\CurrentVersion\' + $rk
                        Add-RunValues $rows $hku ($sid + '\' + $sub) ('HKU\' + $sid + '\' + $sub) $who
                    }
                }
                $wl = Open-SubKey $hku ($sid + '\Software\Microsoft\Windows NT\CurrentVersion\Winlogon')
                if ($null -ne $wl) {
                    try {
                        $v = Get-RegText $wl 'Shell'
                        if ($v -ne '') { [void]$rows.Add([pscustomobject]@{ Type = 'Winlogon'; Location = ('HKU\' + $sid + '\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'); User = $who; Name = 'Shell'; Command = $v; Modified = '' }) }
                    } finally { $wl.Dispose() }
                }
            }
        } finally { $hku.Dispose() }
        $shell = $null
        try { $shell = New-Object -ComObject WScript.Shell } catch { }
        Add-StartupFolder $rows ([System.IO.Path]::Combine([string]$env:ProgramData, 'Microsoft\Windows\Start Menu\Programs\StartUp')) 'All users' $shell
        foreach ($prof in Get-UserProfiles) {
            $who = Resolve-Sid $prof.Sid
            if ($who -eq '') { $who = $prof.Sid }
            Add-StartupFolder $rows ([System.IO.Path]::Combine($prof.Path, 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')) $who $shell
        }
        $cols = 'Type', 'Location', 'User', 'Name', 'Command', 'Modified'
        Save-Table -File 'autoruns.csv' -Columns $cols -Rows $rows -Source 'Run and RunOnce keys (machine and loaded users), startup folders, Winlogon'
    }

    Invoke-Step 'WMI subscriptions' {
        # A subscription is a filter (when), a consumer (what to do) and a
        # binding that joins them. One line for each binding, and one for each
        # consumer that nothing sets off.
        $rows = New-Object System.Collections.ArrayList
        foreach ($ns in 'root/subscription', 'root/default') {
            $filters = @{}
            $consumers = @{}
            $used = @{}
            foreach ($f in @(Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction Stop)) { $filters[[string]$f.Name] = [string]$f.Query }
            foreach ($c in @(Get-CimInstance -Namespace $ns -ClassName __EventConsumer -ErrorAction Stop)) {
                $runs = ''
                if ($c.CommandLineTemplate) { $runs = [string]$c.CommandLineTemplate } elseif ($c.ExecutablePath) { $runs = [string]$c.ExecutablePath }
                elseif ($c.ScriptFileName) { $runs = [string]$c.ScriptFileName } elseif ($c.ScriptText) { $runs = [string]$c.ScriptText }
                $consumers[[string]$c.Name] = @{ Class = [string]$c.CimClass.CimClassName; Runs = $runs }
            }
            $add = {
                param([string]$Consumer, [string]$Filter)
                $c = $consumers[$Consumer]
                [void]$rows.Add([pscustomobject]@{ Consumer = $Consumer; Class = $c.Class; Runs = $c.Runs; Filter = $Filter; Query = $filters[$Filter]; Namespace = $ns })
            }
            foreach ($b in @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction Stop)) {
                $name = [string]$b.Consumer.Name
                $used[$name] = $true
                & $add $name ([string]$b.Filter.Name)
            }
            foreach ($name in @($consumers.Keys)) { if (-not $used.ContainsKey($name)) { & $add $name '' } }
        }
        Save-Table -File 'wmi_subscriptions.csv' -Columns ('Consumer', 'Class', 'Runs', 'Filter', 'Query', 'Namespace') -Rows $rows -Source '__FilterToConsumerBinding, __EventConsumer, __EventFilter'
    }

    Invoke-Step 'Background downloads (BITS)' {
        $jobs = @(if ($script:Elevated) { Get-BitsTransfer -AllUsers -ErrorAction Stop } else { Get-BitsTransfer -ErrorAction Stop })
        $rows = foreach ($j in $jobs) {
            [pscustomobject]@{
                JobId = ([guid]$j.JobId).ToString('B'); DisplayName = $j.DisplayName; State = [string]$j.JobState; Owner = $j.OwnerAccount; Created = $j.CreationTime
                RemoteName = @($j.FileList | ForEach-Object { $_.RemoteName }); LocalName = @($j.FileList | ForEach-Object { $_.LocalName })
                NotifyCommand = (@($j.NotifyCmdLine | Where-Object { $_ }) -join ' ')
            }
        }
        Save-Table -File 'bits_jobs.csv' -Columns ('JobId', 'DisplayName', 'State', 'Owner', 'Created', 'RemoteName', 'LocalName', 'NotifyCommand') -Rows $rows -Source 'Get-BitsTransfer'
    }

    Invoke-Step 'Local users' {
        # Last logon and password change come from Get-LocalUser where it exists.
        $more = @{}
        if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
            try { foreach ($lu in @(Get-LocalUser -ErrorAction Stop)) { $more[[string]$lu.SID] = $lu } } catch { }
        }
        $rows = foreach ($u in @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True')) {
            $last = $null
            $pwSet = $null
            $lu = $more[[string]$u.SID]
            if ($null -ne $lu) {
                if ($lu.LastLogon -is [datetime]) { $last = $lu.LastLogon }
                if ($lu.PasswordLastSet -is [datetime]) { $pwSet = $lu.PasswordLastSet }
            } else {
                # Older systems: ask the local account database directly. An account
                # that has never signed in has no LastLogin property at all.
                try {
                    $v = ([ADSI]('WinNT://{0}/{1},user' -f $env:COMPUTERNAME, $u.Name)).psbase.Properties['LastLogin'].Value
                    if ($v -is [datetime]) { $last = $v }
                } catch { }
            }
            [pscustomobject]@{
                Name = $u.Name; SID = $u.SID; Disabled = $u.Disabled; Lockout = $u.Lockout; PasswordRequired = $u.PasswordRequired
                PasswordChangeable = $u.PasswordChangeable; PasswordExpires = $u.PasswordExpires; FullName = $u.FullName
                Description = $u.Description; LastLogon = $last; PasswordLastSet = $pwSet
            }
        }
        $cols = 'Name', 'SID', 'Disabled', 'Lockout', 'PasswordRequired', 'PasswordChangeable', 'PasswordExpires', 'FullName', 'Description', 'LastLogon', 'PasswordLastSet'
        Save-Table -File 'local_users.csv' -Columns $cols -Rows $rows -Source 'Win32_UserAccount (local accounts), Get-LocalUser'
    }

    Invoke-Step 'Members of Administrators and Remote Desktop Users' {
        $rows = New-Object System.Collections.ArrayList
        # The groups are found by SID because their names are translated on non-English systems.
        foreach ($gsid in 'S-1-5-32-544', 'S-1-5-32-555') {
            $full = Resolve-Sid $gsid
            if ($full -eq '') { Add-CollectionError 'Group members' $gsid 'the group could not be found'; continue }
            $gname = ($full -split '\\')[-1]
            try {
                $g = [ADSI]('WinNT://{0}/{1},group' -f $env:COMPUTERNAME, $gname)
                foreach ($m in @($g.psbase.Invoke('Members'))) {
                    $t = $m.GetType()
                    $path = [string]$t.InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
                    $class = [string]$t.InvokeMember('Class', 'GetProperty', $null, $m, $null)
                    $msid = ''
                    try { $msid = (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$t.InvokeMember('objectSid', 'GetProperty', $null, $m, $null), 0)).Value } catch { }
                    [void]$rows.Add([pscustomobject]@{ Group = $gname; GroupSID = $gsid; Member = (($path -replace '^WinNT://', '') -replace '/', '\'); Class = $class; MemberSID = $msid })
                }
            } catch { Add-CollectionError 'Group members' $gname (Get-ErrText $_) }
        }
        $cols = 'Group', 'GroupSID', 'Member', 'Class', 'MemberSID'
        Save-Table -File 'local_group_members.csv' -Columns $cols -Rows $rows -Source 'local group membership (WinNT provider)'
    }

    Invoke-Step 'SMB shares' {
        $rows = foreach ($s in @(Get-CimInstance -ClassName Win32_Share)) {
            [pscustomobject]@{ Name = $s.Name; Path = $s.Path; Description = $s.Description; Type = $s.Type }
        }
        Save-Table -File 'smb_shares.csv' -Columns ('Name', 'Path', 'Description', 'Type') -Rows $rows -Source 'Win32_Share'
    }
    Invoke-Step 'SMB sessions' {
        $rows = foreach ($s in @(Get-SmbSession -ErrorAction Stop)) {
            [pscustomobject]@{
                SessionId = $s.SessionId; ClientComputerName = $s.ClientComputerName; ClientUserName = $s.ClientUserName
                NumOpens = $s.NumOpens; SecondsExists = $s.SecondsExists; SecondsIdle = $s.SecondsIdle; Dialect = $s.Dialect
            }
        }
        $cols = 'SessionId', 'ClientComputerName', 'ClientUserName', 'NumOpens', 'SecondsExists', 'SecondsIdle', 'Dialect'
        Save-Table -File 'smb_sessions.csv' -Columns $cols -Rows $rows -Source 'Get-SmbSession'
    }
    Invoke-Step 'SMB open files' {
        $rows = foreach ($f in @(Get-SmbOpenFile -ErrorAction Stop)) {
            [pscustomobject]@{
                FileId = $f.FileId; SessionId = $f.SessionId; Path = $f.Path; ShareRelativePath = $f.ShareRelativePath
                ClientComputerName = $f.ClientComputerName; ClientUserName = $f.ClientUserName
            }
        }
        $cols = 'FileId', 'SessionId', 'Path', 'ShareRelativePath', 'ClientComputerName', 'ClientUserName'
        Save-Table -File 'smb_open_files.csv' -Columns $cols -Rows $rows -Source 'Get-SmbOpenFile'
    }

    Invoke-Step 'Defender status' {
        $s = Get-MpComputerStatus -ErrorAction Stop
        $cols = 'AMServiceEnabled', 'AntivirusEnabled', 'AntispywareEnabled', 'RealTimeProtectionEnabled', 'BehaviorMonitorEnabled',
        'IoavProtectionEnabled', 'OnAccessProtectionEnabled', 'NISEnabled', 'IsTamperProtected', 'AMRunningMode', 'AMProductVersion',
        'AMEngineVersion', 'AntivirusSignatureVersion', 'AntivirusSignatureLastUpdated', 'QuickScanEndTime', 'FullScanEndTime'
        Save-Table -File 'defender_status.csv' -Columns $cols -Rows @($s) -Source 'Get-MpComputerStatus'
    }
    Invoke-Step 'Defender detections' {
        $names = @{}
        try { foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $names[[string]$t.ThreatID] = [string]$t.ThreatName } } catch { }
        $rows = foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop)) {
            [pscustomobject]@{
                DetectionID = $d.DetectionID; ThreatID = $d.ThreatID; ThreatName = $names[[string]$d.ThreatID]
                InitialDetectionTime = $d.InitialDetectionTime; LastThreatStatusChangeTime = $d.LastThreatStatusChangeTime
                RemediationTime = $d.RemediationTime; ProcessName = $d.ProcessName; DomainUser = $d.DomainUser
                DetectionSourceTypeID = $d.DetectionSourceTypeID; ThreatStatusID = $d.ThreatStatusID
                ActionSuccess = $d.ActionSuccess; Resources = $d.Resources
            }
        }
        $cols = 'DetectionID', 'ThreatID', 'ThreatName', 'InitialDetectionTime', 'LastThreatStatusChangeTime', 'RemediationTime',
        'ProcessName', 'DomainUser', 'DetectionSourceTypeID', 'ThreatStatusID', 'ActionSuccess', 'Resources'
        Save-Table -File 'defender_detections.csv' -Columns $cols -Rows $rows -Source 'Get-MpThreatDetection, Get-MpThreat'
    }
    Invoke-Step 'Defender exclusions and settings' {
        $pref = Get-MpPreference -ErrorAction Stop
        $rows = New-Object System.Collections.ArrayList
        foreach ($n in 'ExclusionPath', 'ExclusionExtension', 'ExclusionProcess', 'ExclusionIpAddress') {
            foreach ($v in @($pref.$n)) {
                if ($null -ne $v -and [string]$v -ne '') { [void]$rows.Add([pscustomobject]@{ Type = 'Exclusion'; Name = $n; Value = [string]$v }) }
            }
        }
        foreach ($n in 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'DisableScriptScanning',
            'DisableBlockAtFirstSeen', 'MAPSReporting', 'SubmitSamplesConsent', 'PUAProtection', 'EnableControlledFolderAccess', 'EnableNetworkProtection') {
            [void]$rows.Add([pscustomobject]@{ Type = 'Setting'; Name = $n; Value = [string]$pref.$n })
        }
        Save-Table -File 'defender_exclusions.csv' -Columns ('Type', 'Name', 'Value') -Rows $rows -Source 'Get-MpPreference'
    }

    Invoke-Step 'Shadow copies' {
        $rows = foreach ($s in @(Get-CimInstance -ClassName Win32_ShadowCopy)) {
            [pscustomobject]@{
                ID = $s.ID; InstallDate = $s.InstallDate; VolumeName = $s.VolumeName; DeviceObject = $s.DeviceObject
                OriginatingMachine = $s.OriginatingMachine; ClientAccessible = $s.ClientAccessible; Persistent = $s.Persistent
            }
        }
        $cols = 'ID', 'InstallDate', 'VolumeName', 'DeviceObject', 'OriginatingMachine', 'ClientAccessible', 'Persistent'
        Save-Table -File 'shadow_copies.csv' -Columns $cols -Rows $rows -Source 'Win32_ShadowCopy'
    }

    Invoke-Step 'Installed software' {
        $rows = New-Object System.Collections.ArrayList
        $add = {
            param($Base, [string]$Path, [string]$Scope)
            $un = Open-SubKey $Base $Path
            if ($null -eq $un) { return }
            try {
                foreach ($name in $un.GetSubKeyNames()) {
                    $k = Open-SubKey $un $name
                    if ($null -eq $k) { continue }
                    try {
                        $display = Get-RegText $k 'DisplayName'
                        if ($display -eq '') { continue }
                        [void]$rows.Add([pscustomobject]@{
                                DisplayName = $display; DisplayVersion = (Get-RegText $k 'DisplayVersion'); Publisher = (Get-RegText $k 'Publisher')
                                InstallDate = (Get-RegText $k 'InstallDate'); InstallLocation = (Get-RegText $k 'InstallLocation')
                                UninstallString = (Get-RegText $k 'UninstallString'); Scope = $Scope; KeyName = $name
                            })
                    } finally { $k.Dispose() }
                }
            } finally { $un.Dispose() }
        }
        foreach ($view in Get-RegistryViews) {
            $lm = Open-BaseKey 'LocalMachine' $view
            try { & $add $lm 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' $(if ($view -eq 'Registry32') { 'Machine (32-bit)' } else { 'Machine' }) }
            finally { $lm.Dispose() }
        }
        $hku = Open-BaseKey 'Users' 'Default'
        try {
            foreach ($sid in Get-LoadedUserSids) {
                $who = Resolve-Sid $sid
                if ($who -eq '') { $who = $sid }
                & $add $hku ($sid + '\Software\Microsoft\Windows\CurrentVersion\Uninstall') ('User ' + $who)
            }
        } finally { $hku.Dispose() }
        $cols = 'DisplayName', 'DisplayVersion', 'Publisher', 'InstallDate', 'InstallLocation', 'UninstallString', 'Scope', 'KeyName'
        Save-Table -File 'installed_software.csv' -Columns $cols -Rows $rows -Source 'Uninstall registry keys (64-bit, 32-bit and loaded users)'
    }

    Invoke-Step 'DNS client cache' {
        if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
            $rows = foreach ($d in @(Get-DnsClientCache -ErrorAction Stop)) {
                [pscustomobject]@{
                    Entry = $d.Entry; Name = $d.Name; Type = $d.Type; Status = $d.Status; Section = $d.Section
                    TimeToLive = $d.TimeToLive; DataLength = $d.DataLength; Data = $d.Data
                }
            }
            $cols = 'Entry', 'Name', 'Type', 'Status', 'Section', 'TimeToLive', 'DataLength', 'Data'
            Save-Table -File 'dns_cache.csv' -Columns $cols -Rows $rows -Source 'Get-DnsClientCache'
        } else {
            $r = Invoke-Native ([System.IO.Path]::Combine($script:System32, 'ipconfig.exe')) '/displaydns' 120
            Save-Text 'dns_cache.txt' $r.StdOut 'ipconfig.exe /displaydns'
        }
    }

    Invoke-Step 'Firewall rules (enabled)' {
        # The rules are read from the registry, where every rule is one line
        # of name=value pairs. That works without administrator rights and
        # gives ports and programs; the firewall commands need elevation for those.
        $display = @{}
        if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
            try { foreach ($r in @(Get-NetFirewallRule -Enabled True -ErrorAction SilentlyContinue)) { $display[[string]$r.Name] = [string]$r.DisplayName } } catch { }
        }
        $rows = New-Object System.Collections.ArrayList
        $lm = Open-BaseKey 'LocalMachine' $(if ([System.Environment]::Is64BitOperatingSystem) { 'Registry64' } else { 'Default' })
        try {
            $stores = @(
                @('Local', 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'),
                @('Group Policy', 'SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules')
            )
            foreach ($store in $stores) {
                $k = Open-SubKey $lm $store[1]
                if ($null -eq $k) { continue }
                try {
                    foreach ($id in $k.GetValueNames()) {
                        $f = @{}
                        foreach ($part in ([string]$k.GetValue($id, '')).Split('|')) {
                            $i = $part.IndexOf('=')
                            if ($i -le 0) { continue }
                            $key = $part.Substring(0, $i)
                            $val = $part.Substring($i + 1)
                            if ($f.ContainsKey($key)) { $f[$key] = $f[$key] + ',' + $val } else { $f[$key] = $val }
                        }
                        if ([string]$f['Active'] -ne 'TRUE') { continue }
                        $shown = [string]$display[$id]
                        if ($shown -eq '') { $shown = [string]$f['Name'] }
                        # Newer Windows versions add fields such as LPort2_10 and RA42
                        # for values older versions would not understand; keep those too.
                        $all = {
                            param([string[]]$Names)
                            $vals = foreach ($key in @($f.Keys | Sort-Object)) {
                                foreach ($n in $Names) { if ($key -eq $n -or $key -eq ($n + '2') -or $key -like ($n + '2_*')) { $f[$key] } }
                            }
                            @($vals | Where-Object { $_ }) -join ','
                        }
                        [void]$rows.Add([pscustomobject]@{
                                RuleId = $id; DisplayName = $shown; Direction = $f['Dir']; Action = $f['Action']; Profile = $f['Profile']
                                Protocol = $f['Protocol']; LocalPort = (& $all 'LPort'); RemotePort = (& $all 'RPort')
                                LocalAddress = (& $all 'LA4', 'LA6'); RemoteAddress = (& $all 'RA4', 'RA6')
                                Program = $f['App']; Service = $f['Svc']; Package = $f['PFN']; Group = $f['EmbedCtxt']; Store = $store[0]
                            })
                    }
                } finally { $k.Dispose() }
            }
        } finally { $lm.Dispose() }
        $cols = 'RuleId', 'DisplayName', 'Direction', 'Action', 'Profile', 'Protocol', 'LocalPort', 'RemotePort', 'LocalAddress', 'RemoteAddress', 'Program', 'Service', 'Package', 'Group', 'Store'
        Save-Table -File 'firewall_rules.csv' -Columns $cols -Rows $rows -Source 'Windows Firewall rules in the registry (Active=TRUE), local and Group Policy'
    }

    Invoke-Step 'Network adapters and addresses' {
        $rows = foreach ($a in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration)) {
            if (-not $a.IPEnabled -and -not $a.MACAddress) { continue }
            [pscustomobject]@{
                Description = $a.Description; InterfaceIndex = $a.InterfaceIndex; MACAddress = $a.MACAddress; IPEnabled = $a.IPEnabled
                IPAddress = $a.IPAddress; IPSubnet = $a.IPSubnet; DefaultIPGateway = $a.DefaultIPGateway
                DNSServers = $a.DNSServerSearchOrder; DNSDomain = $a.DNSDomain; DHCPEnabled = $a.DHCPEnabled; DHCPServer = $a.DHCPServer
            }
        }
        $cols = 'Description', 'InterfaceIndex', 'MACAddress', 'IPEnabled', 'IPAddress', 'IPSubnet', 'DefaultIPGateway', 'DNSServers', 'DNSDomain', 'DHCPEnabled', 'DHCPServer'
        Save-Table -File 'network_adapters.csv' -Columns $cols -Rows $rows -Source 'Win32_NetworkAdapterConfiguration'
    }

    Invoke-Step 'Mapped drives' {
        # Only the registry is read. Asking Windows about a mapped drive can
        # contact its server, and wait a long time for one that is gone.
        $rows = New-Object System.Collections.ArrayList
        $hku = Open-BaseKey 'Users' 'Default'
        try {
            foreach ($sid in Get-LoadedUserSids) {
                $net = Open-SubKey $hku ($sid + '\Network')
                if ($null -eq $net) { continue }
                try {
                    $who = Resolve-Sid $sid
                    if ($who -eq '') { $who = $sid }
                    foreach ($letter in $net.GetSubKeyNames()) {
                        $k = Open-SubKey $net $letter
                        if ($null -eq $k) { continue }
                        try { [void]$rows.Add([pscustomobject]@{ Source = 'Reconnect at sign-in (registry)'; User = $who; Drive = ($letter.ToUpperInvariant() + ':'); RemotePath = (Get-RegText $k 'RemotePath'); ConnectAs = (Get-RegText $k 'UserName') }) }
                        finally { $k.Dispose() }
                    }
                } finally { $net.Dispose() }
            }
        } finally { $hku.Dispose() }
        Save-Table -File 'mapped_drives.csv' -Columns ('Source', 'User', 'Drive', 'RemotePath', 'ConnectAs') -Rows $rows -Source 'HKU\<SID>\Network'
    }

    Invoke-Step 'USB storage history' {
        $rows = New-Object System.Collections.ArrayList
        $lm = Open-BaseKey 'LocalMachine' $(if ([System.Environment]::Is64BitOperatingSystem) { 'Registry64' } else { 'Default' })
        try {
            $usb = Open-SubKey $lm 'SYSTEM\CurrentControlSet\Enum\USBSTOR'
            if ($null -ne $usb) {
                try {
                    foreach ($dev in $usb.GetSubKeyNames()) {
                        $dk = Open-SubKey $usb $dev
                        if ($null -eq $dk) { continue }
                        try {
                            foreach ($serial in $dk.GetSubKeyNames()) {
                                $k = Open-SubKey $dk $serial
                                if ($null -eq $k) { continue }
                                try {
                                    [void]$rows.Add([pscustomobject]@{
                                            Device = $dev; Serial = $serial; FriendlyName = (Get-RegText $k 'FriendlyName'); DeviceDesc = (Get-RegText $k 'DeviceDesc')
                                            Manufacturer = (Get-RegText $k 'Mfg'); Service = (Get-RegText $k 'Service'); ContainerID = (Get-RegText $k 'ContainerID')
                                            HardwareID = (Get-RegText $k 'HardwareID'); ParentIdPrefix = (Get-RegText $k 'ParentIdPrefix')
                                        })
                                } finally { $k.Dispose() }
                            }
                        } finally { $dk.Dispose() }
                    }
                } finally { $usb.Dispose() }
            }
        } finally { $lm.Dispose() }
        $cols = 'Device', 'Serial', 'FriendlyName', 'DeviceDesc', 'Manufacturer', 'Service', 'ContainerID', 'HardwareID', 'ParentIdPrefix'
        Save-Table -File 'usb_storage.csv' -Columns $cols -Rows $rows -Source 'HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR'
    }

    Invoke-Step 'Remote Desktop settings' {
        $rows = New-Object System.Collections.ArrayList
        $lm = Open-BaseKey 'LocalMachine' $(if ([System.Environment]::Is64BitOperatingSystem) { 'Registry64' } else { 'Default' })
        try {
            $wanted = @(
                @('SYSTEM\CurrentControlSet\Control\Terminal Server', 'fDenyTSConnections'),
                @('SYSTEM\CurrentControlSet\Control\Terminal Server', 'fSingleSessionPerUser'),
                @('SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp', 'PortNumber'),
                @('SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp', 'UserAuthentication'),
                @('SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp', 'SecurityLayer'),
                @('SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services', 'fDenyTSConnections'),
                @('SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services', 'UserAuthentication')
            )
            foreach ($w in $wanted) {
                $k = Open-SubKey $lm $w[0]
                $v = '(not set)'
                if ($null -ne $k) {
                    try { if ($null -ne $k.GetValue($w[1], $null)) { $v = Get-RegText $k $w[1] } } finally { $k.Dispose() }
                }
                [void]$rows.Add([pscustomobject]@{ Key = ('HKLM\' + $w[0]); Name = $w[1]; Value = $v })
            }
        } finally { $lm.Dispose() }
        Save-Table -File 'rdp_settings.csv' -Columns ('Key', 'Name', 'Value') -Rows $rows -Source 'Terminal Server registry keys'
    }
}

# ---------------------------------------------------------------------------
# File listing
# ---------------------------------------------------------------------------

# What a folder with the reparse point attribute is: 'link' (a junction,
# symbolic link or mount point), 'other' (in practice a cloud folder) or
# 'unknown' when Windows would not say. Windows PowerShell may not open some
# protected junctions, such as C:\Documents and Settings, so 'unknown' has to
# be treated like a link: following one can go round in a loop.
# This is what the LinkType property calls; called directly, a refusal is an
# error here instead of looking like "not a link".
function Get-ReparseKind($Dir) {
    try { $type = [Microsoft.PowerShell.Commands.InternalSymbolicLinkLinkCodeMethods]::GetLinkType([psobject]$Dir) }
    catch { return 'unknown' }
    if ([string]$type -ne '') { return 'link' }
    return 'other'
}

# Lists every file under Root as CSV: Path,Size,Created,Modified,Accessed.
# Rows are written as they are found, so memory use does not grow with the
# size of the drive. Junctions, symbolic links and mount points are not
# entered: they lead somewhere that is listed under its own name, or back
# round in a loop. Cloud folders carry the same attribute but are real folders,
# so they are entered unless SkipCloud is set. Everything left out is counted.
function Write-FileListing([string]$Root, [string]$OutFile, [bool]$SkipCloud = $false) {
    $fmt = $script:TimeFormat
    $inv = $script:Inv
    $special = $script:CsvSpecial
    $start = $Root
    $prefix = ''
    if ($Root -match '^[A-Za-z]:\\') {
        # \\?\ lets Windows PowerShell 5.1 walk paths over 260 characters.
        try { [void](New-Object System.IO.DirectoryInfo('\\?\' + $Root)).Exists; $prefix = '\\?\'; $start = $prefix + $Root } catch { }
    }
    $count = [long]0
    $never = $script:NeverTicks
    $lost = @{
        Files = [long]0; Links = 0; Cloud = 0; Unknown = 0; Unreadable = 0; FilesFailed = 0
        FolderPaths = (New-Object System.Collections.ArrayList); FilePaths = (New-Object System.Collections.ArrayList)
    }
    $skip = {
        param([string]$Kind, [string]$Path, [string]$Reason)
        $lost[$Kind]++
        $list = $lost.FolderPaths
        if ($Kind -eq 'FilesFailed') { $list = $lost.FilePaths }
        if ($list.Count -lt 50) {
            if ($prefix -ne '' -and $Path.StartsWith($prefix)) { $Path = $Path.Substring(4) }
            [void]$list.Add(@{ Path = $Path; Reason = $Reason })
        }
    }
    $w = New-Object System.IO.StreamWriter($OutFile, $false, $script:Utf8, 65536)
    try {
        $w.WriteLine('Path,Size,Created,Modified,Accessed')
        $stack = New-Object 'System.Collections.Generic.Stack[string]'
        $stack.Push($start)
        while ($stack.Count -gt 0) {
            $dir = $stack.Pop()
            try {
                $di = New-Object System.IO.DirectoryInfo($dir)
                foreach ($e in $di.EnumerateFileSystemInfos()) {
                    $isFolder = $false
                    try {
                        $attr = [int]$e.Attributes
                        if (($attr -band 16) -ne 0) {
                            $isFolder = $true
                            # A folder. 1024 is the reparse point attribute.
                            if (($attr -band 1024) -ne 0) {
                                $kind = Get-ReparseKind $e
                                if ($kind -eq 'link') { & $skip 'Links' $e.FullName 'a junction, symbolic link or mount point'; continue }
                                if ($kind -eq 'unknown') { & $skip 'Unknown' $e.FullName 'a reparse point whose kind could not be read'; continue }
                                if ($SkipCloud) { & $skip 'Cloud' $e.FullName 'a cloud folder (-NoCloud)'; continue }
                            }
                            $stack.Push($e.FullName)
                            continue
                        }
                        $p = $e.FullName
                        if ($prefix -ne '' -and $p.StartsWith($prefix)) { $p = $p.Substring(4) }
                        if ($p.IndexOfAny($special) -ge 0) { $p = '"' + $p.Replace('"', '""') + '"' }
                        $c = $e.CreationTimeUtc; $m = $e.LastWriteTimeUtc; $a = $e.LastAccessTimeUtc
                        $line = $p + ',' + $e.Length.ToString($inv) + ','
                        if ($c.Ticks -ge $never) { $line += $c.ToString($fmt, $inv) }
                        $line += ','
                        if ($m.Ticks -ge $never) { $line += $m.ToString($fmt, $inv) }
                        $line += ','
                        if ($a.Ticks -ge $never) { $line += $a.ToString($fmt, $inv) }
                        $w.WriteLine($line)
                        $count++
                    } catch {
                        $why = Get-ErrText $_
                        if ($isFolder) { & $skip 'Unreadable' $e.FullName $why } else { & $skip 'FilesFailed' $e.FullName $why }
                    }
                }
            } catch { & $skip 'Unreadable' $dir (Get-ErrText $_) }
        }
    } finally { $w.Dispose() }
    $lost.Files = $count
    return $lost
}

# ---------------------------------------------------------------------------
# Copying artefact files
# ---------------------------------------------------------------------------

# Removes a folder this script made, with everything in it. The \\?\ form is
# tried first because the folder can hold paths over 260 characters.
function Remove-Folder([string]$Path) {
    if ($Path -match '^[A-Za-z]:\\') {
        try { [System.IO.Directory]::Delete('\\?\' + $Path, $true); return } catch { }
    }
    [System.IO.Directory]::Delete($Path, $true)
}

function Remove-PartialFile([string]$Path) {
    try { if ([System.IO.File]::Exists((Get-LongPath $Path))) { [System.IO.File]::Delete((Get-LongPath $Path)) } } catch { }
}

# Copies a file while hashing it. The source is opened for reading only and
# shared with everything else that has it open.
function Copy-WithHash([string]$Source, [string]$Dest) {
    $share = [System.IO.FileShare]'ReadWrite, Delete'
    $in = New-Object System.IO.FileStream((Get-LongPath $Source), [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share, 1048576)
    $total = [long]0
    $hex = ''
    try {
        [void][System.IO.Directory]::CreateDirectory((Get-LongPath ([System.IO.Path]::GetDirectoryName($Dest))))
        $out = New-Object System.IO.FileStream((Get-LongPath $Dest), [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None, 1048576)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $buf = New-Object byte[] 1048576
            while ($true) {
                $n = $in.Read($buf, 0, $buf.Length)
                if ($n -le 0) { break }
                $out.Write($buf, 0, $n)
                [void]$sha.TransformBlock($buf, 0, $n, $null, 0)
                $total += $n
            }
            [void]$sha.TransformFinalBlock($buf, 0, 0)
            $hex = ([System.BitConverter]::ToString($sha.Hash)).Replace('-', '').ToLowerInvariant()
        } finally { $out.Dispose(); $sha.Dispose() }
    } finally { $in.Dispose() }
    return @{ Size = $total; Sha256 = $hex }
}

# For a file Windows keeps locked (registry hives, SRUDB.dat, Amcache):
#   1. esentutl.exe /y <src> /vss /d <dst>   copies it out of a temporary
#      shadow copy of the volume;
#   2. reg.exe save <key> <dst>              for a hive that is loaded, asks
#      the registry itself to write a copy (a clean rewrite of the hive, not
#      the bytes on disk).
# Both are built into Windows and both need administrator rights.
# Returns the way that worked ('' if none) and what was tried.
function Copy-LockedFile([string]$Source, [string]$Dest, [string]$RegKey) {
    $tried = New-Object System.Collections.ArrayList
    $method = ''
    [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($Dest))
    $esent = [System.IO.Path]::Combine($script:System32, 'esentutl.exe')
    if ([System.IO.File]::Exists($esent)) {
        try {
            Remove-PartialFile $Dest
            $r = Invoke-Native $esent ('/y "{0}" /vss /d "{1}"' -f $Source, $Dest) 1800
            if ($r.ExitCode -eq 0 -and [System.IO.File]::Exists($Dest)) { $method = 'esentutl-vss' }
            else { [void]$tried.Add(('esentutl /vss failed (exit code {0}): {1}' -f $r.ExitCode, (Get-LastLine ($r.StdOut + "`n" + $r.StdErr)))) }
        } catch { [void]$tried.Add('esentutl /vss failed: ' + (Get-ErrText $_)) }
    } else { [void]$tried.Add('esentutl.exe is not on this system') }
    if ($method -eq '' -and $RegKey -ne '') {
        try {
            Remove-PartialFile $Dest
            $r = Invoke-Native ([System.IO.Path]::Combine($script:System32, 'reg.exe')) ('save "{0}" "{1}" /y' -f $RegKey, $Dest) 900
            if ($r.ExitCode -eq 0 -and [System.IO.File]::Exists($Dest)) { $method = 'reg-save' }
            else { [void]$tried.Add(('reg save failed (exit code {0}): {1}' -f $r.ExitCode, (Get-LastLine ($r.StdErr + "`n" + $r.StdOut)))) }
        } catch { [void]$tried.Add('reg save failed: ' + (Get-ErrText $_)) }
    }
    if ($method -eq '') { Remove-PartialFile $Dest }
    return @{ Method = $method; Tried = $tried }
}

# Collects one file. Rel is its path under the drive root; it is written to
# the same path under <drive letter>\ in the collection.
# Returns how it was read: 'copy', 'esentutl-vss', 'reg-save', or '' if it
# was not collected.
function Save-File {
    param([string]$Rel, [switch]$Optional, [switch]$Locked, [string]$RegKey = '', [long]$Limit = 0, [switch]$NoPrograms)
    $src = $script:Root + $Rel
    $relOut = $script:DriveLetter + '\' + $Rel
    $key = $relOut.ToLowerInvariant()
    if ($script:Tried.ContainsKey($key)) { return '' }      # two patterns can name one file
    $name = $Rel.Substring($Rel.LastIndexOf('\') + 1).ToLowerInvariant()
    $dot = $name.LastIndexOf('.')
    $why = ''
    if ($script:NeverTaken -contains $name) { $why = 'holds saved sign-ins, passwords or a private key; never collected' }
    elseif ($NoPrograms -and $dot -ge 0 -and $script:ProgramEndings -contains $name.Substring($dot)) { $why = 'a program or an archive in a folder whose files run by themselves; it is named here and was not copied' }
    elseif ($Limit -gt 0) {
        try {
            $len = (New-Object System.IO.FileInfo((Get-LongPath (Get-ReadPath $src)))).Length
            if ($len -gt $Limit) { $why = (Format-Size $len) + ', over the ' + (Format-Size $Limit) + ' this tool takes of one file of this kind' }
        } catch { }
    }
    if ($why -ne '') {
        if (-not [System.IO.File]::Exists((Get-LongPath (Get-ReadPath $src)))) { return '' }
        $script:Tried[$key] = $true
        $script:Now.Found++
        Add-NotCollected $src $why
        return ''
    }
    $dest = [System.IO.Path]::Combine($script:Stage, $relOut)
    $first = $null
    try {
        $r = Copy-WithHash (Get-ReadPath $src) $dest
        $mod = ''
        try {
            $t = [System.IO.File]::GetLastWriteTimeUtc((Get-LongPath (Get-ReadPath $src)))
            [System.IO.File]::SetLastWriteTimeUtc((Get-LongPath $dest), $t)
            $mod = Format-Utc $t
        } catch { }
        Add-CollectionFile $relOut $src $r.Size $r.Sha256 'copy' '' $mod
        $script:Tried[$key] = $true
        $script:Now.Found++; $script:Now.Copied++; $script:Now.Bytes += $r.Size
        return 'copy'
    } catch { $first = $_ }

    Remove-PartialFile $dest
    if (Test-NotFound $first) {
        if (-not $Optional) { Add-CollectionError 'copy' $src 'not found' }
        return ''
    }
    $script:Tried[$key] = $true
    $script:Now.Found++
    $why = Get-ErrText $first
    if (Test-Malware $first) {
        Add-CollectionError 'copy' $src ($why + ' A security product refused this, so no other way of reading it was tried.')
        $script:Unread++
        return ''
    }
    if (-not $Locked) {
        Add-CollectionError 'copy' $src $why
        $script:Unread++
        return ''
    }
    if (-not $script:Elevated) {
        Add-CollectionError 'copy' $src ($why + ' The shadow copy and reg save fallbacks need an administrator prompt, so they were not tried.')
        $script:Unread++
        return ''
    }
    # esentutl and reg are run from the real System32, so they are given the real path.
    $res = Copy-LockedFile $src $dest $RegKey
    if ($res.Method -eq '') {
        Add-CollectionError 'copy' $src ($why + ' Then: ' + (@($res.Tried) -join '; '))
        $script:Unread++
        return ''
    }
    $mod = ''
    try {
        $t = [System.IO.File]::GetLastWriteTimeUtc((Get-LongPath (Get-ReadPath $src)))
        [System.IO.File]::SetLastWriteTimeUtc((Get-LongPath $dest), $t)
        $mod = Format-Utc $t
    } catch { }
    $note = 'plain copy failed (' + $why + ')'
    if ($res.Tried.Count -gt 0) { $note += '; ' + (@($res.Tried) -join '; ') }
    if ($res.Method -eq 'reg-save') { $note += '; saved by the registry itself, so this is a clean rewrite of the hive and not the bytes on disk' }
    $len = (New-Object System.IO.FileInfo($dest)).Length
    Add-CollectionFile $relOut $src $len (Get-FileSha256 $dest) $res.Method $note $mod
    $script:Now.Copied++; $script:Now.Bytes += $len
    return $res.Method
}

# A registry hive and, when the hive itself came off the disk, its two
# transaction logs: a hive copied from a running system can be missing its
# newest changes, which are still in the .LOG1/.LOG2 files.
function Save-Hive {
    param([string]$Rel, [string]$RegKey = '', [switch]$Optional)
    $how = Save-File -Rel $Rel -Locked -RegKey $RegKey -Optional:$Optional
    if ($how -eq 'copy' -or $how -eq 'esentutl-vss') {
        $log1 = Save-File -Rel ($Rel + '.LOG1') -Locked -Optional
        $log2 = Save-File -Rel ($Rel + '.LOG2') -Locked -Optional
        if (-not $script:HiveNote -and (@($how, $log1, $log2) -contains 'esentutl-vss')) {
            $script:HiveNote = $true
            [void]$script:Notes.Add('Registry hives and their .LOG1/.LOG2 files were read one at a time, each from its own shadow copy. A log can be newer than its hive, so replaying it may not work cleanly.')
        }
    }
}

# Files in one folder whose names match a pattern such as *.pf.
function Save-Matching {
    param([string]$RelDir, [string]$Pattern, [switch]$Optional)
    $dir = $script:Root + $RelDir
    $names = $null
    try { $names = [System.IO.Directory]::GetFiles((Get-ReadPath $dir)) }
    catch {
        if (Test-NotFound $_) { if (-not $Optional) { Add-CollectionError 'list' $dir 'folder not found' } }
        else { $script:Now.Unreadable++; Add-CollectionError 'list' $dir (Get-ErrText $_) }
        return
    }
    foreach ($full in $names) {
        $name = [System.IO.Path]::GetFileName($full)
        if ($name -like $Pattern) { [void](Save-File -Rel ($RelDir + '\' + $name)) }
    }
}

# ---------------------------------------------------------------------------
# What is collected, and what came of looking for it
# ---------------------------------------------------------------------------

# The program's switches, and what they are called here.
$script:SwitchNames = @{ '-secrets' = '-IncludeSecrets'; '-tool-settings' = '-IncludeToolSettings'; '-screens' = '-IncludeScreens' }

# What the list of paths cannot say, by item. The program has the same rules.
$script:MustItems = @('prefetch', 'amcache', 'srum', 'event-logs', 'registry-system', 'registry-secrets', 'task-files')    # every Windows has these
$script:WholeItems = @('amcache', 'srum', 'event-logs', 'registry-system', 'registry-secrets', 'registry-users', 'user-access', 'activities',
    'chromium-history', 'firefox-history', 'wmi', 'bits')                                                               # taken whatever their size
$script:LockedItems = @('srum', 'user-access', 'activities', 'chromium-history', 'firefox-history', 'wmi', 'bits', 'device-log', 'firewall-log',
    'defender-log', 'anydesk', 'teamviewer', 'screenconnect', 'splashtop', 'rustdesk')                                  # often held open by Windows or the tool
$script:NoProgramItems = @('startup', 'policy-scripts')                                                                 # programs in there are named, not copied
$script:WebItems = @('iis-logs', 'http-errors', 'apache-logs', 'nginx-logs', 'tomcat-logs', 'exchange-logs')
$script:StrangeItems = @('strange-files', 'strange-scripts')

$script:MaxLogBytes = 256MB       # the largest single tool log, listing or settings file taken
$script:MaxScriptBytes = 5MB      # the largest file taken from a start-up or policy scripts folder
$script:MaxStrangeBytes = 1MB     # the largest file taken from a strange place
$script:MaxStrangeTotal = 50MB    # and all of them together

# Files that hold saved sign-ins, passwords or private keys and nothing else
# worth having. No pattern names them; this is a second lock.
$script:NeverTaken = @('login data', 'login data for account', 'cookies', 'web data', 'account web data', 'local state', 'key3.db', 'key4.db', 'logins.json',
    'logins-backup.json', 'cookies.sqlite', 'signons.sqlite', 'formhistory.sqlite', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', 'cert.pem')
$script:ProgramEndings = @('.exe', '.dll', '.scr', '.com', '.pif', '.cpl', '.sys', '.ocx', '.msi', '.msp', '.zip', '.7z', '.rar', '.iso', '.jar')
$script:ScriptEndings = @('.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.js', '.hta', '.py', '.sh')
$script:TextEndings = @('.txt', '.log', '.csv', '.json', '.xml', '.ini')
$script:PageEndings = @('.asp', '.aspx', '.ashx', '.asmx', '.ascx', '.asax', '.asa', '.cer', '.cdx', '.svc', '.soap', '.cshtml', '.vbhtml', '.php', '.php3', '.php4', '.php5',
    '.php7', '.php8', '.phtml', '.phar', '.jsp', '.jspx', '.jspf', '.jsw', '.jsv', '.war', '.cfm', '.cfc', '.pl', '.cgi')

# A name like this is a sign of what is inside. The file is named, never opened.
$script:SecretName = 'passw|passphrase|pwd|credential|creds|secret|logins?\.|id_(?:rsa|dsa|ecdsa|ed25519)|\.(?:kdbx?|pem|ppk|pfx|p12|key|rdg)$|(?:private|api|access|recovery|licen[cs]e)[ _.-]?key|token|wallet|seed[ _.-]?phrase|mnemonic|cookies|unattend|sysprep'
# Folders this script, or the program, made for an earlier collection.
$script:OwnFolder = '_\d{8}-\d{6}Z(?:-\d+)?\\'

# Where websites keep their pages, besides the folders their settings name.
$script:SiteFolders = @('inetpub\wwwroot', 'xampp\htdocs', 'xampp\tomcat\webapps', 'wamp*\www', 'Apache*\htdocs', 'nginx*\html', 'Tomcat*\webapps', 'apache-tomcat*\webapps',
    'Program Files*\Apache Software Foundation\Apache*\htdocs', 'Program Files*\Apache Software Foundation\Tomcat*\webapps',
    'Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy', 'Program Files\Microsoft\Exchange Server\V15\ClientAccess',
    'Program Files\Common Files\microsoft shared\Web Server Extensions\*\TEMPLATE\LAYOUTS')

function Get-Catalogue {
    if ($null -eq $script:Catalogue) { $script:Catalogue = $script:CatalogueJson | ConvertFrom-Json }
    return $script:Catalogue
}

function Test-Asked([string]$Needs) {
    switch ($Needs) {
        '' { return $true }
        '-secrets' { return [bool]$script:IncludeSecrets }
        '-tool-settings' { return [bool]$script:IncludeToolSettings }
        '-screens' { return [bool]$script:IncludeScreens }
    }
    return $false
}

function Write-Catalogue {
    'What {0} {1} picks up. This is only the list: nothing was collected.' -f $script:ToolName, $script:ToolVersion
    foreach ($group in (Get-Catalogue)) {
        ''
        $group.name.ToUpperInvariant()
        $group.question
        foreach ($item in $group.items) {
            $tags = @()
            if ($item.switch -ne '') { $tags += 'only with ' + $script:SwitchNames[$item.switch] }
            if ($item.tools -eq 'program') { $tags += 'only trawl-collect.exe' }
            if ($item.server) { $tags += 'mostly on servers' }
            $name = $item.name
            if ($tags.Count -gt 0) { $name += ' [' + ($tags -join '; ') + ']' }
            ''
            '  ' + $name
            '    ' + $item.why
            foreach ($p in $item.where) { '      ' + $p }
        }
    }
}

# Starts counting for one item.
function Set-Look([string]$Id) {
    if (-not $script:Seen.ContainsKey($Id)) { $script:Seen[$Id] = @{ Found = 0; Copied = 0; Bytes = [long]0; Unreadable = 0 } }
    $script:Now = $script:Seen[$Id]
}

function Add-NotCollected([string]$Source, [string]$Reason) {
    [void]$script:NotCollected.Add(@{ Source = $Source; Reason = $Reason })
}

# One line for every item of the catalogue. Found 0 with no Unreadable and no
# Skipped means "looked, and there were none".
function Get-Looked {
    $live = @{}
    foreach ($f in $script:Files) { if ($f.Path.StartsWith('Live/')) { $live[$f.Path] = $f.Size } }
    foreach ($group in (Get-Catalogue)) {
        foreach ($item in $group.items) {
            $l = @{ Id = $item.id; Found = 0; Copied = 0; Bytes = [long]0; Unreadable = 0; Skipped = '' }
            $s = $script:Seen[$item.id]
            if ($null -ne $s) { foreach ($k in 'Found', 'Copied', 'Bytes', 'Unreadable') { $l[$k] = $s[$k] } }
            $isLive = $item.where[0].StartsWith('Live\')
            if ($item.tools -eq 'program') { $l.Skipped = 'only trawl-collect.exe collects this' }
            elseif (-not (Test-Asked $item.switch)) { $l.Skipped = 'needs ' + $script:SwitchNames[$item.switch] }
            elseif ($script:SkipPersist -and $item.id -eq 'persistence') { $l.Skipped = '-NoPersist' }
            elseif ($script:OnlyLive -and (-not $isLive -or @('listing', 'web-pages') -contains $item.id)) { $l.Skipped = '-LiveOnly' }
            elseif ($script:SkipStrange -and $script:StrangeItems -contains $item.id) { $l.Skipped = '-NoStrange' }
            elseif ($script:SkipListing -and $item.id -eq 'listing') { $l.Skipped = '-NoListing' }
            elseif ($isLive) {
                foreach ($w in $item.where) {
                    $p = $w.Replace('\', '/')
                    if ($live.ContainsKey($p)) { $l.Found++; $l.Copied++; $l.Bytes += $live[$p] }
                }
                # No site folder means no listing of its pages, and that is an answer.
                if ($l.Found -eq 0 -and $item.id -ne 'web-pages') { $l.Unreadable = 1 }
            }
            $l
        }
    }
}

function Format-Size([long]$Bytes) {
    $units = 'B', 'KiB', 'MiB', 'GiB', 'TiB'
    $n = [double]$Bytes
    $i = 0
    while ($n -ge 1024 -and $i -lt $units.Count - 1) { $n /= 1024; $i++ }
    if ($i -eq 0) { return ('{0} B' -f $Bytes) }
    return $n.ToString('0.0', $script:Inv) + ' ' + $units[$i]
}

function Format-Count([long]$N, [string]$What) {
    if ($N -eq 1) { return '1 ' + $What }
    return ('{0} {1}s' -f $N, $What)
}

# What was picked up, one line for each group.
function Get-Summary($Looked) {
    $by = @{}
    foreach ($l in $Looked) { $by[$l.Id] = $l }
    foreach ($group in (Get-Catalogue)) {
        $copied = 0; $left = 0; $away = 0; $skipped = 0; $bytes = [long]0; $because = ''
        foreach ($item in $group.items) {
            $l = $by[$item.id]
            $copied += $l.Copied; $bytes += $l.Bytes; $away += $l.Unreadable; $left += $l.Found - $l.Copied
            if ($l.Skipped -ne '') { $skipped++; if ($because -eq '' -or $because -like 'only *') { $because = $l.Skipped } }
        }
        $text = 'none found'
        if ($copied -gt 0) { $text = (Format-Count $copied 'file') + ', ' + (Format-Size $bytes) }
        elseif ($skipped -eq @($group.items).Count) { $text = 'not looked for (' + $because + ')' }
        if ($left -gt 0) { $text += '; {0} more seen and not copied' -f $left }
        if ($away -gt 0) { $text += '; ' + (Format-Count $away 'place') + ' could not be looked in' }
        '  {0,-32} {1}' -f $group.name, $text
    }
}

# ---------------------------------------------------------------------------
# Copying what the catalogue names
# ---------------------------------------------------------------------------

# The names in one folder: Dirs (links left out) and Files, or nothing when it
# cannot be listed. Folders in a user's profile are kept, because several
# patterns go through the same ones.
function Get-Names([string]$Rel) {
    $dir = $script:Root + $Rel
    $keep = $dir.IndexOf('\AppData\', [System.StringComparison]::OrdinalIgnoreCase) -ge 0
    if ($keep -and $script:NameCache.ContainsKey($dir)) {
        $hit = $script:NameCache[$dir]
        if ($hit -is [string]) { if ($hit -eq 'denied') { $script:Now.Unreadable++ }; return $null }
        return $hit
    }
    $out = $null
    try {
        $dirs = New-Object System.Collections.ArrayList
        $files = New-Object System.Collections.ArrayList
        foreach ($it in (New-Object System.IO.DirectoryInfo((Get-LongPath (Get-ReadPath $dir)))).GetFileSystemInfos()) {
            $attr = [int]$it.Attributes
            if (($attr -band 16) -eq 0) { [void]$files.Add($it.Name) } elseif (($attr -band 1024) -eq 0) { [void]$dirs.Add($it.Name) }
        }
        $out = @{ Dirs = $dirs; Files = $files }
        if ($keep) { $script:NameCache[$dir] = $out }
    } catch {
        $state = 'none'
        if (-not (Test-NotFound $_)) {
            $state = 'denied'
            $script:Now.Unreadable++
            if (-not $script:ListFailed.ContainsKey($dir)) {
                $script:ListFailed[$dir] = $true
                Add-CollectionError 'list' $dir (Get-ErrText $_)
            }
        }
        if ($keep) { $script:NameCache[$dir] = $state }
    }
    return $out
}

# Every file below a folder. Links are not followed.
function Find-Tree([string]$RelDir) {
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($RelDir)
    $n = 0
    while ($stack.Count -gt 0) {
        $rel = $stack.Pop()
        if (++$n -gt 100000) { Add-CollectionError 'list' ($script:Root + $rel) 'too many folders; the rest were not followed'; return }
        $names = Get-Names $rel
        if ($null -eq $names) { continue }
        foreach ($d in $names.Dirs) { $stack.Push($rel + '\' + $d) }
        foreach ($f in $names.Files) { $rel + '\' + $f }
    }
}

# Paths under the root that match a pattern, where "*" stands for any
# characters inside one name and a last part of "**" for every file below. Links
# are not followed and a folder that is not there is normal. A last part without
# "*" is only checked for with -MustExist. Nothing is opened. A folder that
# cannot be listed is reported once.
function Find-Paths {
    param([string]$Pattern, [switch]$MustExist, [switch]$Folders)
    $parts = $Pattern.Split('\')
    $found = @('')
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $part = $parts[$i]
        $last = $i -eq $parts.Count - 1
        $next = New-Object System.Collections.ArrayList
        foreach ($base in $found) {
            if ($part -eq '**') { foreach ($f in @(Find-Tree $base)) { [void]$next.Add($f) }; continue }
            $prefix = $base
            if ($base -ne '') { $prefix = $base + '\' }
            if (-not $part.Contains('*') -and -not ($last -and $MustExist)) {
                # Below a folder that was found by a pattern, most of these are not there. Asking
                # first is much quicker than being told by an error.
                if (-not $last -and $i -gt 2 -and $parts[$i - 1].Contains('*') -and -not [System.IO.Directory]::Exists((Get-LongPath (Get-ReadPath ($script:Root + $prefix + $part))))) { continue }
                [void]$next.Add($prefix + $part)
                continue
            }
            $names = Get-Names $base
            if ($null -eq $names) { continue }
            $from = $names.Dirs
            if ($last -and -not $Folders) { $from = $names.Files }
            foreach ($name in $from) { if ($part -eq '*' -or $name -like $part) { [void]$next.Add($prefix + $name) } }
        }
        $found = $next.ToArray()
    }
    return $found
}

# Collects every file that matches the patterns. None of them has to be there.
function Save-Patterns([string[]]$Patterns, [switch]$Locked, [long]$Limit = 0, [switch]$NoPrograms) {
    foreach ($p in $Patterns) {
        foreach ($rel in @(Find-Paths $p)) { [void](Save-File -Rel $rel -Optional -Locked:$Locked -Limit $Limit -NoPrograms:$NoPrograms) }
    }
}

# Every file below a folder that has to be there. Links are not followed.
function Save-Tree {
    param([string]$RelDir)
    if (-not [System.IO.Directory]::Exists((Get-ReadPath ($script:Root + $RelDir)))) { Add-CollectionError 'list' ($script:Root + $RelDir) 'folder not found'; return }
    foreach ($rel in @(Find-Tree $RelDir)) { [void](Save-File -Rel $rel) }
}

# The registry of each person. reg save needs the account number (SID) of a
# loaded hive, so profile folders are matched to those first.
function Save-UserHives([string[]]$Patterns) {
    $sidOf = @{}
    $loaded = @{}
    if ($script:IsLiveRoot) {
        foreach ($prof in Get-UserProfiles) { $sidOf[$prof.Path.ToLowerInvariant()] = $prof.Sid }
        foreach ($s in Get-LoadedUserSids) { $loaded[$s] = $true }
    }
    foreach ($p in $Patterns) {
        foreach ($rel in @(Find-Paths $p)) {
            $sid = [string]$sidOf[($script:Root + ($rel.Split('\')[0..1] -join '\')).ToLowerInvariant()]
            $key = ''
            if ($sid -ne '' -and $loaded.ContainsKey($sid)) {
                $key = 'HKU\' + $sid
                if ($rel -like '*\UsrClass.dat') { $key += '_Classes' }
            }
            Save-Hive -Rel $rel -RegKey $key -Optional
        }
    }
}

# Collects one item of the catalogue.
function Save-Item($Item) {
    Set-Look $Item.id
    $paths = @($Item.where | ForEach-Object { $_.Substring(3) })
    $hives = @($paths | Where-Object { $_ -notmatch '\.LOG[12]$' })     # Save-Hive takes the logs with each hive
    switch ($Item.id) {
        'registry-users' { Save-UserHives $hives; return }
        'amcache' { foreach ($h in $hives) { Save-Hive -Rel $h }; return }
        { $_ -eq 'registry-system' -or $_ -eq 'registry-secrets' } {
            foreach ($h in $hives) {
                $key = ''
                if ($script:IsLiveRoot) { $key = 'HKLM\' + $h.Split('\')[-1] }
                Save-Hive -Rel $h -RegKey $key
            }
            return
        }
    }
    $locked = $script:LockedItems -contains $Item.id
    if ($script:MustItems -contains $Item.id) {
        foreach ($p in $paths) {
            $cut = $p.LastIndexOf('\')
            $name = $p.Substring($cut + 1)
            if ($name -eq '**') { Save-Tree -RelDir $p.Substring(0, $cut) }
            elseif ($name.Contains('*')) { Save-Matching -RelDir $p.Substring(0, $cut) -Pattern $name }
            else { [void](Save-File -Rel $p -Locked:$locked) }
        }
        return
    }
    $noPrograms = $script:NoProgramItems -contains $Item.id
    $limit = [long]$script:MaxLogBytes
    if ($noPrograms) { $limit = $script:MaxScriptBytes }
    if ($script:WholeItems -contains $Item.id) { $limit = 0 }
    Save-Patterns -Patterns $paths -Locked:$locked -Limit $limit -NoPrograms:$noPrograms
    if ($Item.id -eq 'transcripts' -and [string]$script:TranscriptFolder -ne '') { Save-NamedTranscripts }
}

# The folder policy sends PowerShell transcripts to, which can be anywhere.
function Get-TranscriptFolder {
    $lm = Open-BaseKey 'LocalMachine' $(if ([System.Environment]::Is64BitOperatingSystem) { 'Registry64' } else { 'Default' })
    try {
        foreach ($sub in 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription', 'SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription') {
            $k = Open-SubKey $lm $sub
            if ($null -eq $k) { continue }
            try { $v = (Get-RegText $k 'OutputDirectory').Trim(); if ($v -ne '') { return $v } } finally { $k.Dispose() }
        }
    } finally { $lm.Dispose() }
    return ''
}

function Save-NamedTranscripts {
    $at = Resolve-Place $script:TranscriptFolder
    if ($at.Why -ne '') {
        Add-NotCollected $script:TranscriptFolder ('the folder PowerShell transcripts go to by policy; ' + $at.Why)
        $script:Now.Unreadable++
        return
    }
    Use-Drive $at.Letter { Save-Patterns -Patterns @(($at.Rel + '\PowerShell_transcript*.txt'), ($at.Rel + '\*\PowerShell_transcript*.txt')) -Limit $script:MaxLogBytes }
}

# ---------------------------------------------------------------------------
# Where a web server's own settings say its logs and pages are
# ---------------------------------------------------------------------------

# The root folder of another disk of this machine, or nothing for a letter that
# is not one: a network drive would mean contacting another machine.
function Get-OtherRoot([string]$Letter) {
    try { if ((New-Object System.IO.DriveInfo($Letter)).DriveType -eq [System.IO.DriveType]::Fixed) { return $Letter + ':\' } } catch { }
    return ''
}

# Does something with another drive as the one being read.
function Use-Drive([string]$Letter, [scriptblock]$Action) {
    if ($Letter -eq $script:DriveLetter) { & $Action; return }
    $was = @($script:Root, $script:DriveLetter, $script:IsLiveRoot)
    $script:Root = Get-OtherRoot $Letter
    $script:DriveLetter = $Letter
    $script:IsLiveRoot = $false
    try { & $Action } finally { $script:Root, $script:DriveLetter, $script:IsLiveRoot = $was }
}

# A path from a settings file in one form: backslashes, joined to the folder it
# is relative to, with "." and ".." worked out.
function Join-ConfPath([string]$Base, [string]$Path) {
    $p = $Path.Trim().Replace('/', '\')
    if ($p.StartsWith('\\')) { return $p }
    if ($p -notmatch '^.:') {
        if ($p.StartsWith('\') -and $Base.Length -ge 2) { $p = $Base.Substring(0, 2) + $p } else { $p = $Base + '\' + $p }
    }
    $parts = New-Object System.Collections.ArrayList
    foreach ($part in $p.Split('\')) {
        if ($part -eq '' -or $part -eq '.') { continue }
        if ($part -eq '..') { if ($parts.Count -gt 1) { $parts.RemoveAt($parts.Count - 1) }; continue }
        [void]$parts.Add($part)
    }
    return ($parts -join '\')
}

# Which drive and path of this machine a full path from a settings file means.
# Why is empty when it can be looked at.
function Resolve-Place([string]$Full) {
    $p = $Full.Trim()
    $here = $script:DriveLetter + ':'
    $known = @(@('%SystemDrive%', $here), @('%SystemRoot%', ($here + '\Windows')), @('%windir%', ($here + '\Windows')), @('%ProgramData%', ($here + '\ProgramData')),
        @('%ALLUSERSPROFILE%', ($here + '\ProgramData')), @('%ProgramFiles%', ($here + '\Program Files')), @('%PUBLIC%', ($here + '\Users\Public')))
    foreach ($v in $known) {
        if ($p.StartsWith($v[0], [System.StringComparison]::OrdinalIgnoreCase)) { $p = $v[1] + $p.Substring($v[0].Length); break }
    }
    $p = $p.Replace('/', '\')
    $no = @{ Letter = ''; Rel = ''; Why = 'the path could not be worked out' }
    if ($p.StartsWith('\\')) { $no.Why = 'it is on another machine, which this tool does not contact'; return $no }
    if ($p -notmatch '^[A-Za-z]:\\' -or $p.Substring(2) -match '[%$:<>|"?]') { return $no }
    $on = $p.Substring(0, 1).ToUpperInvariant()
    $path = Join-ConfPath '' $p
    if ($path.Length -lt 4) { return $no }
    $rel = $path.Substring(3)
    if ($on -eq $script:DriveLetter) { return @{ Letter = $on; Rel = $rel; Why = '' } }
    # On a drive that was put in this machine to be examined, C: in its settings is that drive.
    if (-not $script:SystemRootDrive) {
        if ($on -eq 'C') { return @{ Letter = $script:DriveLetter; Rel = $rel; Why = '' } }
        $no.Why = 'it is on another drive of the machine these settings came from'
        return $no
    }
    if ((Get-OtherRoot $on) -eq '') { $no.Why = ('drive {0}: is not a disk in this machine' -f $on); return $no }
    return @{ Letter = $on; Rel = $rel; Why = '' }
}

# The settings files that match a full path, read in memory: @{ Path; Text }.
function Read-Conf([string]$Pattern) {
    $at = Resolve-Place $Pattern
    if ($at.Why -ne '') { return }      # a log in a file that cannot be reached is not known about
    Use-Drive $at.Letter {
        foreach ($rel in @(Find-Paths $at.Rel)) {
            $path = $script:DriveLetter + ':\' + $rel
            try {
                $full = Get-LongPath (Get-ReadPath ($script:Root + $rel))
                if ((New-Object System.IO.FileInfo($full)).Length -gt 16MB) { continue }
                $fs = New-Object System.IO.FileStream($full, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
                $r = New-Object System.IO.StreamReader($fs, $script:Utf8, $true)
                try { @{ Path = $path; Text = $r.ReadToEnd() } } finally { $r.Dispose() }
            } catch {
                if (-not (Test-NotFound $_)) { Add-CollectionError 'web-settings' $path ('could not be read, so logs it names in other folders are not known: ' + (Get-ErrText $_)) }
            }
        }
    }
}

# What applicationHost.config says: the folders logs go to, and the folders of sites.
function Get-IisConf([string]$Text) {
    $logs = New-Object System.Collections.ArrayList
    $sites = New-Object System.Collections.ArrayList
    $set = New-Object System.Xml.XmlReaderSettings
    $set.XmlResolver = $null
    $set.DtdProcessing = [System.Xml.DtdProcessing]::Ignore
    $problem = ''
    $r = [System.Xml.XmlReader]::Create((New-Object System.IO.StringReader($Text)), $set)
    try {
        while ($r.Read()) {
            if ($r.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
            if (@('logFile', 'centralW3CLogFile', 'centralBinaryLogFile') -contains $r.LocalName) { $v = $r.GetAttribute('directory'); $list = $logs }
            elseif ($r.LocalName -eq 'virtualDirectory') { $v = $r.GetAttribute('physicalPath'); $list = $sites }
            else { continue }
            if ($v -and $list -notcontains $v.Trim()) { [void]$list.Add($v.Trim()) }
        }
    } catch { $problem = 'not readable as XML: ' + (Get-ErrText $_) } finally { $r.Dispose() }
    return @{ Logs = $logs; Sites = $sites; Problem = $problem }
}

# A line of settings split on spaces, keeping what is in quotes together.
function Split-Words([string]$Line) {
    foreach ($m in [regex]::Matches($Line, '(?:"(?:\\"|[^"])*"?|''[^'']*''?|[^\s"''])+')) {
        [regex]::Replace($m.Value, '\\"|["'']', { param($x) if ($x.Value.Length -eq 2) { '"' } else { '' } })
    }
}

# Follows httpd.conf and what it includes. The variables, the server's folder and
# what was found are in State, which every included file adds to.
function Read-ApacheConf([string]$Pattern, [hashtable]$State, [int]$Depth = 0) {
    if ($Depth -gt 5) { return }
    foreach ($f in @(Read-Conf $Pattern)) {
        if (++$State.Files -gt 300) { return }
        foreach ($line in ($f.Text -split "`r?`n")) {
            $line = $line.Trim()
            if ($line -eq '' -or $line[0] -eq '#') { continue }
            $verb = ($line -split '\s', 2)[0].ToLowerInvariant()
            if (@('define', 'serverroot', 'include', 'includeoptional', 'errorlog', 'customlog', 'transferlog', 'globallog', 'scriptlog', 'documentroot') -notcontains $verb) { continue }
            $w = @(Split-Words $line)
            if ($w.Count -lt 2) { continue }
            $v = @(foreach ($x in $w) { [regex]::Replace($x, '\$\{([^}]*)\}', { param($m) if ($State.Vars.ContainsKey($m.Groups[1].Value)) { $State.Vars[$m.Groups[1].Value] } else { $m.Value } }) })
            switch ($verb) {
                'define' { if ($v.Count -gt 2) { $State.Vars[$v[1]] = $v[2] } }
                'serverroot' { $State.Root = Join-ConfPath $State.Root $v[1] }
                'documentroot' { [void]$State.Sites.Add((Join-ConfPath $State.Root $v[1])) }
                { $_ -like 'include*' } { Read-ApacheConf (Join-ConfPath $State.Root $v[1]) $State ($Depth + 1) }
                { $_ -like '*log' } {
                    $p = $v[1]
                    if ($p -like 'syslog*') { $p = '' }
                    elseif ($p.StartsWith('|')) {
                        # Sent to a program that starts a new file each day: the file is in its command.
                        $p = [string](@(Split-Words $p.TrimStart('|', '$')) | Select-Object -Skip 1 | Where-Object { -not $_.StartsWith('-') -and $_ -match '[/\\.]' } | Select-Object -First 1)
                    }
                    if ($p -ne '') { [void]$State.Logs.Add((Join-ConfPath $State.Root $p)) }
                }
            }
        }
    }
}

# The same for nginx.conf. State.Root is the server's folder, State.Conf the one its settings are in.
function Read-NginxConf([string]$Pattern, [hashtable]$State, [int]$Depth = 0) {
    if ($Depth -gt 5) { return }
    foreach ($f in @(Read-Conf $Pattern)) {
        if (++$State.Files -gt 300) { return }
        $text = [regex]::Replace($f.Text, '(?m)(^|[\s;])#.*$', '$1')
        foreach ($st in $text.Split([char[]]@(';', '{', '}'))) {
            $w = @(Split-Words $st)
            if ($w.Count -lt 2) { continue }
            switch ($w[0]) {
                'include' { Read-NginxConf (Join-ConfPath $State.Conf $w[1]) $State ($Depth + 1) }
                'root' { [void]$State.Sites.Add((Join-ConfPath $State.Root $w[1])) }
                { $_ -eq 'access_log' -or $_ -eq 'error_log' } { if ($w[1] -notmatch '^(?:off$|stderr$|syslog:|memory:)') { [void]$State.Logs.Add((Join-ConfPath $State.Root $w[1])) } }
            }
        }
    }
}

# Turns the path of one log into a pattern that also finds the older ones
# beside it: access.log also names access.log.1, and access.%Y-%m-%d.log one for each day.
function ConvertTo-LogPattern([string]$Path) {
    $cut = $Path.LastIndexOf('\') + 1
    $name = $Path.Substring($cut)
    $star = [regex]::Replace($name, '%[-#^0-9]*[A-Za-z]|\$\{?\w+\}?', '*')
    if ($star -cne $name) { $name = $star }
    elseif ($name.LastIndexOf('.') -gt 0) { $name = $name.Substring(0, $name.LastIndexOf('.')) }
    if (-not $name.EndsWith('*')) { $name += '*' }
    if ($name.Trim('*', '.', '-', '_') -eq '') { $name = '*log*' }
    return $Path.Substring(0, $cut) + $name
}

# Reads the settings of every web server found: the logs they name, each with
# the item it belongs to, and the folders of their sites.
function Get-WebConf {
    $named = New-Object System.Collections.ArrayList
    $sites = New-Object System.Collections.ArrayList
    $done = @{}
    $add = {
        param([string]$Id, [string]$By, [string]$Path, [string]$Pattern)
        $key = ($Id + $Pattern).ToLowerInvariant()
        if (-not $done.ContainsKey($key)) { $done[$key] = $true; [void]$named.Add(@{ Id = $Id; By = $By; Path = $Path; Pattern = $Pattern }) }
    }
    $where = @(foreach ($g in (Get-Catalogue)) { foreach ($i in $g.items) { if ($i.id -eq 'web-settings') { $i.where } } })
    foreach ($w in $where) {
        foreach ($f in @(Read-Conf ($script:DriveLetter + $w.Substring(1)))) {
            $kind = $f.Path.Split('\')[-1]
            if ($kind -eq 'applicationHost.config') {
                $c = Get-IisConf $f.Text
                if ($c.Problem -ne '') { Add-CollectionError 'web-settings' $f.Path $c.Problem }
                foreach ($d in $c.Logs) {
                    $d = $d.Replace('/', '\').TrimEnd('\')
                    & $add 'iis-logs' $f.Path $d ($d + '\*.log')
                    & $add 'iis-logs' $f.Path $d ($d + '\*\*.log')
                }
                foreach ($d in $c.Sites) { [void]$sites.Add($d) }
            } elseif ($kind -eq 'httpd.conf' -or $kind -eq 'nginx.conf') {
                $conf = Join-ConfPath '' ($f.Path + '\..')
                $state = @{ Root = (Join-ConfPath '' ($conf + '\..')); Conf = $conf; Vars = @{}; Files = 0
                    Logs = (New-Object System.Collections.ArrayList); Sites = (New-Object System.Collections.ArrayList) }
                $id = 'apache-logs'
                if ($kind -eq 'nginx.conf') { $id = 'nginx-logs'; Read-NginxConf $f.Path $state } else { Read-ApacheConf $f.Path $state }
                foreach ($log in $state.Logs) { & $add $id $f.Path $log (ConvertTo-LogPattern $log) }
                foreach ($d in $state.Sites) { [void]$sites.Add($d) }
            }
        }
    }
    return @{ Named = $named; Sites = $sites }
}

# ---------------------------------------------------------------------------
# Files that are chosen by their age and size as well as by where they are
# ---------------------------------------------------------------------------

# Adds the files that match a pattern on the drive being read. Pick says whether
# a file of this path is wanted at all.
function Add-Candidates($To, [string]$Id, [string]$Pattern, [scriptblock]$Pick = $null) {
    Set-Look $Id
    foreach ($rel in @(Find-Paths $Pattern)) {
        $key = ($script:DriveLetter + '\' + $rel).ToLowerInvariant()
        if ($script:Tried.ContainsKey($key) -or $script:Picked.ContainsKey($key)) { continue }
        if ($null -ne $Pick -and -not (& $Pick $rel)) { continue }
        try {
            $fi = New-Object System.IO.FileInfo((Get-LongPath (Get-ReadPath ($script:Root + $rel))))
            $len = $fi.Length
            $script:Picked[$key] = $true
            [void]$To.Add([pscustomobject]@{
                    Id = $Id; Letter = $script:DriveLetter; Rel = $rel; Size = $len; Mod = $fi.LastWriteTimeUtc
                    Script = [int]($script:ScriptEndings -contains $fi.Extension.ToLowerInvariant())
                })
        } catch {
            if (-not (Test-NotFound $_)) { $script:Picked[$key] = $true; $script:Now.Found++; Add-CollectionError 'copy' ($script:Root + $rel) (Get-ErrText $_) }
        }
    }
}

# Collects candidates, scripts first and then the newest, until the limits are
# reached. What is left is noted by folder.
function Save-Chosen($From, [hashtable]$Limits) {
    $left = @{}
    $order = New-Object System.Collections.ArrayList
    $spent = [long]0
    foreach ($f in @($From | Sort-Object -Property @{ Expression = 'Script'; Descending = $true }, @{ Expression = 'Mod'; Descending = $true })) {
        Set-Look $f.Id
        $why = ''
        if ($Limits.Each -gt 0 -and $f.Size -gt $Limits.Each) { $why = $Limits.Big }
        elseif ($null -ne $Limits.Oldest -and $f.Mod -lt $Limits.Oldest) { $why = $Limits.Old }
        elseif ($Limits.Total -gt 0 -and $spent + $f.Size -gt $Limits.Total) { $why = $Limits.Spent }
        if ($why -eq '') {
            $before = $script:Now.Bytes
            Use-Drive $f.Letter { [void](Save-File -Rel $f.Rel -Optional) }
            $spent += $script:Now.Bytes - $before
            continue
        }
        $script:Now.Found++
        $cut = [math]::Max(0, $f.Rel.LastIndexOf('\'))
        $folder = $f.Letter + ':\' + $f.Rel.Substring(0, $cut)
        $key = $why + '|' + $folder.ToLowerInvariant()
        if (-not $left.ContainsKey($key)) { $left[$key] = @{ Why = $why; Folder = $folder.TrimEnd('\') + '\'; Files = (New-Object System.Collections.ArrayList); Size = [long]0 }; [void]$order.Add($key) }
        [void]$left[$key].Files.Add($f)
        $left[$key].Size += $f.Size
    }
    foreach ($key in $order) {
        $g = $left[$key]
        if ($g.Files.Count -le 5) { foreach ($f in $g.Files) { Add-NotCollected ($f.Letter + ':\' + $f.Rel) ((Format-Size $f.Size) + '; ' + $g.Why) } }
        else { Add-NotCollected $g.Folder ('{0} files here, {1} together; {2}' -f $g.Files.Count, (Format-Size $g.Size), $g.Why) }
    }
}

# Web server logs: from the usual folders and from the ones their settings
# name, the newest first.
function Save-WebLogs($Items, $Conf) {
    $list = New-Object System.Collections.ArrayList
    foreach ($item in $Items) { foreach ($w in $item.where) { Add-Candidates $list $item.id $w.Substring(3) } }
    $told = @{}
    foreach ($n in $Conf.Named) {
        $at = Resolve-Place $n.Pattern
        if ($at.Why -ne '') {
            if (-not $told.ContainsKey($n.Path)) {
                $told[$n.Path] = $true
                Add-NotCollected $n.Path ('web logs, named in ' + $n.By + '; ' + $at.Why)
                Set-Look $n.Id
                $script:Now.Unreadable++
            }
            continue
        }
        Use-Drive $at.Letter { Add-Candidates $list $n.Id $at.Rel }
    }
    $oldest = $null
    if ($script:WebLogDays -gt 0) { $oldest = $script:Started.AddDays(-$script:WebLogDays) }
    Save-Chosen $list @{
        Each = 0; Total = [long]$script:WebLogMaxMB * 1MB; Oldest = $oldest
        Old = ('web logs last written more than {0} days before this run; -WebDays takes older ones' -f $script:WebLogDays)
        Spent = ('over the {0} for all web logs together, newest first; -WebMaxMB takes more' -f (Format-Size ([long]$script:WebLogMaxMB * 1MB)))
    }
}

# Names, sizes and times of the pages with code in them, for each site.
function Save-WebPages($Conf) {
    $roots = New-Object System.Collections.ArrayList
    foreach ($p in $script:SiteFolders) { foreach ($rel in @(Find-Paths $p -MustExist -Folders)) { [void]$roots.Add(@{ Letter = $script:DriveLetter; Rel = $rel }) } }
    foreach ($s in $Conf.Sites) { $at = Resolve-Place $s; if ($at.Why -eq '') { [void]$roots.Add($at) } }
    $rows = New-Object System.Collections.ArrayList
    $done = @{}
    $script:SiteCount = 0
    foreach ($r in $roots) {
        Use-Drive $r.Letter {
            if (-not [System.IO.Directory]::Exists((Get-LongPath (Get-ReadPath ($script:Root + $r.Rel))))) { return }
            $script:SiteCount++
            foreach ($rel in @(Find-Tree $r.Rel)) {
                $dot = $rel.LastIndexOf('.')
                if ($dot -lt 0 -or $script:PageEndings -notcontains $rel.Substring($dot).ToLowerInvariant()) { continue }
                $full = $script:DriveLetter + ':\' + $rel
                if ($done.ContainsKey($full) -or $rows.Count -ge 200000) { continue }
                $done[$full] = $true
                try {
                    $fi = New-Object System.IO.FileInfo((Get-LongPath (Get-ReadPath ($script:Root + $rel))))
                    [void]$rows.Add([pscustomobject]@{ Site = ($script:DriveLetter + ':\' + $r.Rel); Path = $full; Size = $fi.Length; Created = $fi.CreationTimeUtc; Modified = $fi.LastWriteTimeUtc; Accessed = $fi.LastAccessTimeUtc })
                } catch { }
            }
        }
    }
    if ($script:SiteCount -eq 0) { return }       # no website on this machine
    if ($rows.Count -ge 200000) { [void]$script:Notes.Add('Live/web_pages.csv stops at 200,000 pages.') }
    Save-Table -File 'web_pages.csv' -Columns ('Site', 'Path', 'Size', 'Created', 'Modified', 'Accessed') -Rows $rows -Source 'files with code in them, in the folder of each website found'
}

# What to do with a file in a strange place: 'take', 'secret' (its name says to
# leave it alone) or '' for one that is not of interest.
function Test-StrangeFile([string]$Id, [string]$Rel) {
    $name = $Rel.Substring($Rel.LastIndexOf('\') + 1).ToLowerInvariant()
    if ($name.StartsWith('__psscriptpolicytest_') -or $name -eq 'desktop.ini' -or $name.StartsWith('$r') -or $name.StartsWith('$i')) { return '' }
    if ($Rel -match $script:OwnFolder) { return '' }
    $end = ''
    if ($name.LastIndexOf('.') -ge 0) { $end = $name.Substring($name.LastIndexOf('.')) }
    $isScript = $script:ScriptEndings -contains $end
    $files = $Id -eq 'strange-files'
    # A password safe or a key is worth naming whatever its ending.
    if ($name -match $script:SecretName -and ($isScript -or $files)) { return 'secret' }
    if ($isScript -or ($files -and $script:TextEndings -contains $end)) { return 'take' }
    return ''
}

function Save-Strange($Items) {
    $list = New-Object System.Collections.ArrayList
    foreach ($item in $Items) {
        $pick = {
            param([string]$Rel)
            $what = Test-StrangeFile $item.id $Rel
            if ($what -eq 'secret') {
                $script:Picked[($script:DriveLetter + '\' + $Rel).ToLowerInvariant()] = $true
                $script:Now.Found++
                Add-NotCollected ($script:DriveLetter + ':\' + $Rel) 'its name suggests that it holds a password or a key, so it was not opened'
            }
            return $what -eq 'take'
        }
        foreach ($w in $item.where) { Add-Candidates $list $item.id $w.Substring(3) $pick }
    }
    Save-Chosen $list @{
        Each = [long]$script:MaxStrangeBytes; Total = [long]$script:MaxStrangeTotal; Oldest = $null
        Big = ('larger than the {0} taken of one file from an unusual folder' -f (Format-Size $script:MaxStrangeBytes))
        Spent = ('over the {0} for all files from unusual folders together' -f (Format-Size $script:MaxStrangeTotal))
    }
}

# Says which files are here that can hold something private and were not asked
# for: the paths only, so that somebody can go back for them.
function Write-LeftOut {
    $kinds = @(
        @('-tool-settings', 'Settings', 'tool settings, which can hold saved passwords or tokens'),
        @('-screens', 'Pieces of screens', 'small pictures of the screens of machines this one connected to')
    )
    foreach ($k in $kinds) {
        if (Test-Asked $k[0]) { continue }
        $use = $script:SwitchNames[$k[0]]
        $there = New-Object System.Collections.ArrayList
        foreach ($group in (Get-Catalogue)) {
            foreach ($item in $group.items) {
                if ($item.switch -ne $k[0]) { continue }
                Set-Look $item.id
                foreach ($w in $item.where) {
                    foreach ($rel in @(Find-Paths $w.Substring(3) -MustExist)) {
                        $key = ($script:DriveLetter + '\' + $rel).ToLowerInvariant()
                        if ($script:Tried.ContainsKey($key)) { continue }
                        $script:Tried[$key] = $true
                        $script:Now.Found++
                        [void]$there.Add($rel)
                    }
                }
            }
        }
        if ($there.Count -eq 0) { continue }
        Write-Host ('    {0}: {1} found and NOT collected: {2}. Use {3} to take them:' -f $k[1], $there.Count, $k[2], $use)
        foreach ($rel in $there) {
            Write-Host ('    ' + $script:Root + $rel)
            Add-NotCollected ($script:Root + $rel) ($k[2] + '; use ' + $use + ' to collect')
        }
        [void]$script:Notes.Add(('{0} on this machine and NOT collected: {1}. notCollected lists them. Use {2} to collect them.' -f (Format-Count $there.Count 'file'), $k[2], $use))
    }
}

function Invoke-FileCollection {
    Write-Host ('Files from ' + $script:Root + ':')
    $before = $script:Files.Count
    $web = @()
    $strange = @()
    foreach ($group in (Get-Catalogue)) {
        $shown = $false
        foreach ($item in $group.items) {
            if ($item.tools -eq 'program' -or -not $item.where[0].StartsWith('C:\') -or -not (Test-Asked $item.switch)) { continue }
            if ($script:WebItems -contains $item.id) { $web += $item; continue }
            if ($script:StrangeItems -contains $item.id) { $strange += $item; continue }
            if (-not $shown) { $shown = $true; Write-Host ('  ' + $group.name) }
            $had = $script:Files.Count
            Invoke-Step $item.name { Save-Item $item } -Silent
            if ($script:Files.Count -gt $had) { Write-Host ('    {0}: {1}' -f $item.name, (Format-Count ($script:Files.Count - $had) 'file')) }
        }
    }
    $conf = @{ Named = @(); Sites = @() }
    Set-Look 'web-settings'
    Invoke-Step 'Web servers' { $script:WebConf = Get-WebConf }
    if ($null -ne $script:WebConf) { $conf = $script:WebConf }
    Invoke-Step 'Web server logs' { Save-WebLogs $web $conf } -Silent
    Set-Look 'web-pages'
    Invoke-Step 'Web pages with code in them' { Save-WebPages $conf } -Silent
    if (-not $script:SkipStrange) { Invoke-Step 'Small files in unusual folders' { Save-Strange $strange } }
    Invoke-Step 'Left out unless asked for' { Write-LeftOut }

    Write-Host ('  {0} files copied' -f ($script:Files.Count - $before))
    if ($script:Unread -gt 0) { Write-Host ('  {0} files could not be read; each is listed in collection.json' -f $script:Unread) }
}

# ---------------------------------------------------------------------------
# What is still set to run
# ---------------------------------------------------------------------------

# This is the same check as in trawl-collect.exe (persist.go and gather.go):
# the signs, their points and the words are in persist.json, and both are
# tested on testdata/persist-cases.json. Everything is read. Nothing is turned
# off, and how to do that is only ever given as text.
#
# Two things PowerShell cannot see without extra code: when a registry key was
# last written, so the date of the file is used, and tasks hidden from the list.

$script:KeyCV = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
$script:KeyNT = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$script:KeyControl = 'HKLM\SYSTEM\CurrentControlSet\Control'
$script:KeyServices = 'HKLM\SYSTEM\CurrentControlSet\Services'

function Get-PersistRules {
    if ($null -ne $script:Rules) { return $script:Rules }
    $j = $script:PersistJson | ConvertFrom-Json
    $r = @{ RecentDays = [int]$j.recentDays; Show = [int]$j.show; Tools = @($j.tools) }
    foreach ($part in 'words', 'signs', 'kinds', 'folders', 'patterns', 'known') {
        $h = @{}
        foreach ($p in $j.$part.PSObject.Properties) { $h[$p.Name] = $p.Value }
        $r[$part] = $h
    }
    foreach ($part in 'accessibility', 'windowsNames', 'lookAlikes', 'hosts', 'inline', 'scripts', 'hide') { $r[$part] = @($j.$part) }
    $script:Rules = $r
    return $r
}

# A file name in lower case without its folder or ".exe".
function Get-BareName([string]$Path) {
    $n = $Path.Replace('/', '\')
    $n = $n.Substring($n.LastIndexOf('\') + 1).ToLowerInvariant()
    if ($n.EndsWith('.exe')) { $n = $n.Substring(0, $n.Length - 4) }
    return $n
}

function Get-Ending([string]$Path) {
    $n = $Path.Substring($Path.LastIndexOf('\') + 1)
    $i = $n.LastIndexOf('.')
    if ($i -lt 0) { return '' }
    return $n.Substring($i).ToLowerInvariant()
}

# The kind of folder a file is in: odd, windows, programs, outside, or '' when
# there is no full path.
function Get-PlaceOf([string]$Path) {
    $r = Get-PersistRules
    $p = $Path.Replace('/', '\').ToLowerInvariant()
    if ($p.StartsWith('\\?\')) { $p = $p.Substring(4) }
    if ($p.StartsWith('\\')) { return 'outside' }     # on another machine
    if ($p.Length -lt 4 -or $p[1] -ne ':' -or $p[2] -ne '\') { return '' }
    $p = $p.Substring(3)
    foreach ($kind in 'odd', 'windows', 'programs') {
        foreach ($rx in $r.folders[$kind]) { if ($p -match $rx) { return $kind } }
    }
    return 'outside'
}

# The file that matters: what a script host runs, when the entry starts one,
# and otherwise the program itself.
function Get-Subject($E) {
    if ($E.Target -and (Get-PersistRules).hosts -contains (Get-BareName $E.Program)) { return $E.Target }
    return [string]$E.Program
}

function New-Entry([hashtable]$With) {
    $e = @{
        Kind = ''; Name = ''; Runs = ''; Where = ''; Account = ''; SetUp = $null; Value = ''; Usual = ''; Program = ''; Target = ''; Exists = ''
        Signed = ''; Signer = ''; Running = ''; Off = $false; Hidden = $false; Signs = (New-Object System.Collections.ArrayList); Extra = ''
        Rank = 'ordinary'; Score = 0; Why = ''; Part = ''
    }
    foreach ($k in $With.Keys) {
        if ($k -eq 'Signs') { foreach ($s in $With.Signs) { [void]$e.Signs.Add($s) } } else { $e[$k] = $With[$k] }
    }
    return $e
}

function Add-Sign($E, [string]$Id) { if (-not $E.Signs.Contains($Id)) { [void]$E.Signs.Add($Id) } }

function Split-Program([string]$Cmd) {
    $c = $Cmd.Trim()
    if ($c.StartsWith('"')) {
        $i = $c.IndexOf('"', 1)
        if ($i -gt 0) { return @($c.Substring(1, $i - 1), $c.Substring($i + 1)) }
        return @($c.Substring(1), '')
    }
    if ($c -match '^(.*?\.(?:exe|com|bat|cmd|scr|sys|dll|cpl|msc|ps1|vbs))(?:[\s,]|$)') { return @($Matches[1], $c.Substring($Matches[1].Length)) }
    $i = $c.IndexOfAny([char[]]" `t")
    if ($i -gt 0) { return @($c.Substring(0, $i), $c.Substring($i)) }
    return @($c, '')
}

# Gives an entry its rank and the reasons for it. Since is when this machine
# was set up: everything looks new for a while after that, so it does not count.
function Set-Rank($E, [datetime]$Now, $Since) {
    $r = Get-PersistRules
    if ($E.Off) { $E.Rank = 'ordinary'; $E.Score = 0; $E.Why = $r.words.offline; return }
    $cmd = [string]$E.Runs
    $isHost = $r.hosts -contains (Get-BareName $E.Program)
    $subject = Get-Subject $E
    $place = Get-PlaceOf $subject
    $away = $place -eq 'odd' -or $place -eq 'outside'
    $isScript = $r.scripts -contains (Get-Ending $subject)
    if ($cmd -match $r.patterns.encoded) { Add-Sign $E 'encoded' }
    if ($cmd -match $r.patterns.fetches -or ($isHost -and $cmd -match $r.patterns.url)) { Add-Sign $E 'fetches' }
    if ($isHost -and $cmd -match $r.patterns.window) { Add-Sign $E 'window' }
    if ($isHost) {
        $rest = @(Split-Program $cmd)[1]
        if ($E.Target) { if ($away) { Add-Sign $E 'host' } }
        elseif ($r.inline -contains (Get-BareName $E.Program) -and $rest.Trim() -ne '' -and $rest -notmatch $r.patterns.tidy) { Add-Sign $E 'host' }
        if (($E.Kind -eq 'run' -or $E.Kind -eq 'startup') -and $away -and $isScript) { Add-Sign $E 'startscript' }
    }
    if ($place -eq 'odd' -or ($place -eq 'outside' -and $E.Kind -ne 'com')) { Add-Sign $E $place }
    $bare = Get-BareName $subject
    if ($r.lookAlikes -contains $bare -or ($r.windowsNames -contains $bare -and $place -ne 'windows' -and $place -ne '')) { Add-Sign $E 'copy' }
    if ($E.Exists -eq 'no') { if ($subject -ne '') { Add-Sign $E 'missing' } }
    elseif ($E.Signed -eq 'no' -and -not $isScript) {
        Add-Sign $E 'unsigned'
        if ($place -eq 'windows') { Add-Sign $E 'unsignedwindows' }
        if ($E.Kind -eq 'driver') { Add-Sign $E 'driver' }
    }
    if ($E.Hidden -and $E.Signs.Count -gt 0) { Add-Sign $E 'hiddentask' }
    $recent = $false
    if ($E.Signs.Count -gt 0 -and $null -ne $E.SetUp -and $E.SetUp -le $Now.AddDays(1) -and ($Now - $E.SetUp).TotalDays -lt $r.RecentDays -and
        ($null -eq $Since -or ($E.SetUp - $Since).TotalHours -gt 48)) {
        $recent = $true
        Add-Sign $E 'recent'
    }
    $strong = $false
    $score = 0
    $why = New-Object System.Collections.ArrayList
    foreach ($id in $E.Signs) {
        $s = $r.signs[$id]
        $score += [int]$s[0]
        # With its file gone an entry cannot run, wherever it points to.
        if ($s[1] -and -not ($id -eq 'odd' -and $E.Exists -eq 'no')) { $strong = $true }
        if ($recent -and ($id -eq 'remote' -or $id -eq 'tunnel' -or $id -eq 'unsignedwindows')) { $strong = $true }
        if ($s[2] -ne '' -and -not ($id -eq 'recent' -and $E.Signs.Contains('newadmin'))) { [void]$why.Add($s[2]) }
    }
    if ($E.Extra) { [void]$why.Add($E.Extra) }
    $E.Score = $score
    if ($strong -and $score -ge 4) { $E.Rank = 'first' } elseif ($score -ge 3) { $E.Rank = 'look' } else { $E.Rank = 'ordinary' }
    if ($E.Rank -ne 'ordinary' -and $E.Signed -eq 'unknown' -and $E.Exists -ne 'no' -and -not $isScript -and $subject -ne '') { [void]$why.Add($r.words.unchecked) }
    $E.Why = $why -join ' '
}

# Ranks every entry and puts them in order: what to look at first, what is
# worth a look, then the rest.
function Get-Ranked($List, [datetime]$Now, $Since) {
    $r = Get-PersistRules
    $best = @{}
    foreach ($e in $List) {
        Set-Rank $e $Now $Since
        if ($e.Part -and (-not $best.ContainsKey($e.Part) -or $e.Score -gt $best[$e.Part].Score)) { $best[$e.Part] = $e }
    }
    # The service, task or start-up entry of a remote access program is said
    # once, under the program, with whatever stood out about it.
    foreach ($e in $List) {
        if ($e.Kind -ne 'remote' -or -not $best.ContainsKey($e.Name) -or $best[$e.Name].Off) { continue }
        foreach ($id in @($best[$e.Name].Signs)) { if ($id -ne 'recent') { Add-Sign $e $id } }
        Set-Rank $e $Now $Since
    }
    $order = @{ first = 0; look = 1; ordinary = 2 }
    $i = 0
    $keyed = foreach ($e in $List) {
        if ($e.Part -and -not $e.Off) { $e.Rank = 'ordinary'; $e.Why = $r.words.part.Replace('{tool}', $e.Part) }
        $i++
        $points = 0
        if ($e.Rank -ne 'ordinary') { $points = -$e.Score }
        [pscustomobject]@{ A = $order[$e.Rank]; B = $points; C = $e.Kind; D = $i; E = $e }
    }
    return @($keyed | Sort-Object A, B, C, D | ForEach-Object { $_.E })
}

# Takes passwords, keys and tokens out of a command line. It would sooner hide
# too much: the record itself is in the collection.
function Hide-Secret([string]$Text) {
    foreach ($rx in (Get-PersistRules).hide) { $Text = [regex]::Replace($Text, $rx, '${1}(hidden)', 'IgnoreCase') }
    return [regex]::Replace($Text, '[A-Za-z0-9+/_-]{32,}={0,2}', [System.Text.RegularExpressions.MatchEvaluator] {
            param($m)
            $v = $m.Value
            if ($v -match '^(?:[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|S-1-[0-9-]+(?:_Classes)?)$' -or $v -notmatch '[0-9]' -or $v.ToLowerInvariant() -ceq $v -or $v.ToUpperInvariant() -ceq $v) { return $v }
            return ('(hidden, {0} characters)' -f $v.Length)
        })
}

# One line, with nothing in it that a console would act on.
function Format-Plain([string]$Text) { return (($Text -replace '[\t\r\n]', ' ') -replace '[\p{Cc}\p{Cf}\uFFFD]', '').Trim() }

function Format-Cut([string]$Text, [int]$Max) {
    if ($Text.Length -gt $Max) { return $Text.Substring(0, $Max) + '...' }
    return $Text
}

# How to turn an entry off by hand: text, never run. A name that could turn
# into a second command when pasted is not put into one.
function Get-TurnOff($E) {
    $r = Get-PersistRules
    $k = $r.kinds[$E.Kind]
    $text = [string]$k[1]
    $parts = @(@('{where}', [string]$E.Where), @('{value}', [string]$E.Value), @('{usual}', [string]$E.Usual), @('{name}', [string]$E.Name))
    $command = $text.Contains('.exe')
    foreach ($p in $parts) {
        if ($text.Contains($p[0]) -and ($p[1] -eq '' -or ($command -and $p[1] -match '["''`$%&|<>^!;\r\n\x00]'))) { return $r.words.unsafe.Replace('{tool}', $k[2]) }
    }
    foreach ($p in $parts) { $text = $text.Replace($p[0], $p[1]) }
    return Format-Plain $text
}

# One line of persistence.csv. The website reads these names.
$script:PersistColumns = 'Rank', 'Kind', 'Name', 'Runs', 'Where', 'Account', 'SetUpUtc', 'Signed', 'Running', 'Why', 'TurnOff'

function Get-EntryRow($E) {
    $set = ''
    if ($null -ne $E.SetUp) { $set = $E.SetUp.ToString('yyyy-MM-ddTHH:mm:ssZ', $script:Inv) }
    $signed = [string]$E.Signed
    if ($signed -eq 'yes' -and $E.Signer) { $signed = 'yes: ' + $E.Signer }
    if ($E.Exists -eq 'no') { $signed = '' }
    $where = [string]$E.Where
    if ($E.Kind -eq 'bits' -or $E.Kind -eq 'wmi') { $where = Hide-Secret $where }
    return [pscustomobject]@{
        Rank = $E.Rank; Kind = (Get-PersistRules).kinds[$E.Kind][0]; Name = (Format-Plain $E.Name); Runs = (Format-Plain (Hide-Secret $E.Runs))
        Where = (Format-Plain $where); Account = (Format-Plain $E.Account); SetUpUtc = $set; Signed = (Format-Plain $signed); Running = $E.Running
        Why = (Format-Plain (Hide-Secret $E.Why)); TurnOff = (Get-TurnOff $E)
    }
}

# Text in lines of at most Width characters.
function Format-Wrapped([string]$Text, [int]$Width) {
    $out = New-Object System.Collections.ArrayList
    $line = ''
    foreach ($w in ($Text -split '\s+')) {
        if ($w -eq '') { continue }
        if ($line -ne '' -and $line.Length + 1 + $w.Length -gt $Width) { [void]$out.Add($line); $line = '' }
        if ($line -ne '') { $line += ' ' }
        $line += $w
    }
    if ($line -ne '' -or $out.Count -eq 0) { [void]$out.Add($line) }
    return $out
}

function Format-Ago([datetime]$When, [datetime]$Now) {
    $days = [int][math]::Floor(($Now - $When).TotalDays)
    if ($days -lt 1) { return 'in the last day' }
    if ($days -lt 60) { return (Format-Count $days 'day') + ' ago' }
    if ($days -lt 730) { return (Format-Count ([math]::Floor($days / 30)) 'month') + ' ago' }
    return (Format-Count ([math]::Floor($days / 365)) 'year') + ' ago'
}

# The list shown at the end, and written beside the zip.
function Get-ScreenList($List, $Looked, $Away, [datetime]$Now) {
    $r = Get-PersistRules
    $out = New-Object System.Collections.ArrayList
    [void]$out.Add($r.words.title)
    [void]$out.Add('-' * $r.words.title.Length)
    $n = 0
    $waiting = 0
    foreach ($rank in 'first', 'look') {
        $shown = $false
        foreach ($e in $List) {
            if ($e.Rank -ne $rank) { continue }
            if ($n -ge $r.Show) { $waiting++; continue }
            if (-not $shown) { $shown = $true; [void]$out.Add(''); [void]$out.Add($r.words[$rank]) }
            $n++
            $row = Get-EntryRow $e
            [void]$out.Add('')
            [void]$out.Add(('{0,2}. {1}: {2}' -f $n, $row.Kind, (Format-Cut $row.Name 120)))
            $field = '    {0,-10}{1}'
            if ($row.Runs -ne '') { [void]$out.Add(($field -f 'Runs', (Format-Cut $row.Runs 300))) }
            if ($row.Where -ne '' -and $row.Where -ne $row.Runs) { [void]$out.Add(($field -f 'Where', (Format-Cut $row.Where 300))) }
            $label = 'Why'
            foreach ($line in @(Format-Wrapped $row.Why 84)) { [void]$out.Add(($field -f $label, $line)); $label = '' }
            if ($null -ne $e.SetUp) { [void]$out.Add(($field -f 'Set up', ($e.SetUp.ToString('d MMMM yyyy HH:mm', $script:Inv) + ' UTC, ' + (Format-Ago $e.SetUp $Now)))) }
            [void]$out.Add(($field -f 'Turn off', $row.TurnOff))
        }
    }
    if ($n -eq 0) { [void]$out.Add(''); foreach ($line in @(Format-Wrapped $r.words.none 90)) { [void]$out.Add($line) } }
    if ($waiting -gt 0) { [void]$out.Add(''); [void]$out.Add($r.words.more.Replace('{n}', [string]$waiting)) }
    [void]$out.Add('')
    if (@($Looked).Count -gt 0) { foreach ($line in @(Format-Wrapped ($r.words.looked + ' ' + (@($Looked) -join ', ') + '.') 90)) { [void]$out.Add($line) } }
    if (@($Away).Count -gt 0) { foreach ($line in @(Format-Wrapped ($r.words.away + ' ' + (@($Away) -join ', ') + '.') 90)) { [void]$out.Add($line) } }
    if ($n -gt 0) { foreach ($line in @(Format-Wrapped $r.words.advice 90)) { [void]$out.Add($line) } }
    return $out
}

# --- finding the entries

function Add-Unseen([string]$What) { if (-not $script:Unseen.Contains($What)) { [void]$script:Unseen.Add($What) } }

# A registry key, open for reading, or nothing. Path starts with HKLM\ or HKU\.
function Open-Key([string]$Path, [switch]$Quietly) {
    $hive = 'LocalMachine'
    $rest = $Path.Substring($Path.IndexOf('\') + 1)
    if ($Path.StartsWith('HKU\')) { $hive = 'Users' }
    if (-not $script:BaseKeys.ContainsKey($hive)) {
        $script:BaseKeys[$hive] = Open-BaseKey $hive $(if ([System.Environment]::Is64BitOperatingSystem) { 'Registry64' } else { 'Default' })
    }
    try { return $script:BaseKeys[$hive].OpenSubKey($rest) }
    catch {
        if (-not $Quietly) { Add-Unseen $script:StillStep }
        return $null
    }
}

# A key's values as text by name, and a number where one is stored. The names
# of the keys below it are under '\'. Nothing when there is no such key.
function Read-Key([string]$Path, [switch]$Quietly) {
    $k = Open-Key $Path -Quietly:$Quietly
    if ($null -eq $k) { return $null }
    try {
        $h = @{ '\' = @($k.GetSubKeyNames()) }
        $names = New-Object System.Collections.ArrayList
        foreach ($n in $k.GetValueNames()) {
            [void]$names.Add($n)
            $v = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($v -is [string[]]) { $v = $v -join '; ' }
            $h['=' + $n] = $v
        }
        $h['names'] = $names
        return $h
    } finally { $k.Dispose() }
}

function Get-Text($Key, [string]$Name) {
    if ($null -eq $Key) { return '' }
    $v = $Key['=' + $Name]
    if ($v -is [string]) { return $v }
    return ''
}

function Get-Number($Key, [string]$Name) {
    if ($null -eq $Key) { return -1 }
    $v = $Key['=' + $Name]
    if ($v -is [int]) { return $v }
    return -1
}

function Get-Below($Key) { if ($null -eq $Key) { return @() }; return @($Key['\']) }

# Puts in the values of %VARIABLES%. Folder is the profile of the person the
# command belongs to, whose folders are not the ones of whoever runs this.
function Expand-Names([string]$Text, [string]$Folder) {
    if (-not $Text.Contains('%')) { return $Text }
    if ($Folder) {
        $own = @{ userprofile = $Folder; appdata = $Folder + '\AppData\Roaming'; localappdata = $Folder + '\AppData\Local'; temp = $Folder + '\AppData\Local\Temp'; tmp = $Folder + '\AppData\Local\Temp' }
        foreach ($k in $own.Keys) { $Text = [regex]::Replace($Text, '%' + $k + '%', $own[$k].Replace('$', '$$'), 'IgnoreCase') }
    }
    return [System.Environment]::ExpandEnvironmentVariables($Text)
}

# Only files on this machine's own disks are asked about: a path on a network
# drive would contact another machine.
function Test-OwnDisk([string]$Path) {
    if ($Path.Length -le 3 -or $Path[1] -ne ':') { return $false }
    $d = $Path.Substring(0, 1).ToUpperInvariant()
    if (-not $script:OwnDisks.ContainsKey($d)) { $script:OwnDisks[$d] = (Get-OtherRoot $d) -ne '' }
    return $script:OwnDisks[$d]
}

function Test-FileThere([string]$Path) { return (Test-OwnDisk $Path) -and [System.IO.File]::Exists((Get-ReadPath $Path)) }

# A program name as Windows stores it, as a full path. A name with no folder is
# looked for where Windows would.
function Get-FullProgram([string]$Name) {
    $n = $Name.Trim().Replace('/', '\').Trim('"')
    if ($n -eq '') { return '' }
    $root = $script:SysRoot
    if ($n.StartsWith('\??\') -or $n.StartsWith('\\?\')) { return $n.Substring(4) }
    if ($n -like '\SystemRoot\*') { return $root + $n.Substring(11) }
    if ($n -like 'system32\*' -or $n -like 'syswow64\*') { return $root + '\' + $n }
    if (-not $n.StartsWith('\\') -and -not ($n.Length -gt 2 -and $n[1] -eq ':')) {
        if ($n.Contains('\')) { return '' }
        $tries = @($n)
        if ((Get-Ending $n) -eq '') { $tries = @(($n + '.exe'), $n) }
        foreach ($t in $tries) {
            $key = $t.ToLowerInvariant()
            if (-not $script:FoundPrograms.ContainsKey($key)) {
                $hit = ''
                foreach ($dir in '\System32\', '\', '\System32\WindowsPowerShell\v1.0\', '\System32\wbem\') { if (Test-FileThere ($root + $dir + $t)) { $hit = $root + $dir + $t; break } }
                if ($hit -eq '') { $hit = (Get-Text (Read-Key ('HKLM\' + $script:KeyCV + '\App Paths\' + $t) -Quietly) '').Trim('"') }
                $script:FoundPrograms[$key] = $hit
            }
            if ($script:FoundPrograms[$key] -ne '') { return $script:FoundPrograms[$key] }
        }
        return ''
    }
    if ((Get-Ending $n) -eq '' -and -not (Test-FileThere $n) -and (Test-FileThere ($n + '.exe'))) { $n += '.exe' }
    return $n
}

# Works out which file a command starts and, when that is a script host, which
# file it is told to run.
function Set-Aim($E, [string]$Folder) {
    $r = Get-PersistRules
    $two = @(Split-Program (Expand-Names $E.Runs $Folder))
    $E.Program = Get-FullProgram $two[0]
    if ($E.Program -eq '') { $E.Program = $two[0].Trim('"') }
    if ($r.hosts -notcontains (Get-BareName $E.Program)) { return }
    foreach ($m in [regex]::Matches($two[1], $r.patterns.target, 'IgnoreCase')) {
        $t = $m.Groups[1].Value
        if ($r.hosts -notcontains (Get-BareName $t)) { $E.Target = $t; return }
    }
}

function Add-Entry([hashtable]$With) {
    $e = New-Entry $With
    [void]$script:Still.Add($e)
    return $e
}

# A table the live part wrote, or nothing when it could not.
function Read-LiveTable([string]$File) {
    $path = [System.IO.Path]::Combine($script:LiveDir, $File)
    if (-not [System.IO.File]::Exists($path)) { return $null }
    return , @(Import-Csv -LiteralPath $path -Encoding UTF8)
}

function ConvertTo-TaskTime([string]$Text) {
    $d = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]'AssumeLocal, AdjustToUniversal'
    if ([datetime]::TryParse($Text, $script:Inv, $styles, [ref]$d) -and $d.Year -gt 1980) { return $d }
    return $null
}

function Find-StillServices {
    $on = @{}
    $known = $true
    try {
        [void](Get-Service -Name 'RpcSs')     # this loads the class used here
        foreach ($s in [System.ServiceProcess.ServiceController]::GetServices()) { $on[$s.ServiceName] = $s.Status -eq 'Running' }
        foreach ($s in [System.ServiceProcess.ServiceController]::GetDevices()) { $on[$s.ServiceName] = $s.Status -eq 'Running' }
    } catch { $known = $false; Add-Unseen 'which services are running' }
    foreach ($name in (Get-Below (Read-Key $script:KeyServices))) {
        $path = $script:KeyServices + '\' + $name
        $k = Read-Key $path
        $type = Get-Number $k 'Type'
        if ($type -lt 0 -or ($type -band 0x3f) -eq 4 -or ($type -band 0x80) -ne 0) { continue }
        $e = New-Entry @{ Kind = 'service'; Name = $name; Runs = (Get-Text $k 'ImagePath'); Where = $path; Account = (Get-Text $k 'ObjectName'); Off = ((Get-Number $k 'Start') -eq 4) }
        if (($type -band 0x0b) -ne 0) {
            $e.Kind = 'driver'
            if ($e.Runs -eq '') { $e.Runs = '\SystemRoot\System32\drivers\' + $name + '.sys' }
        }
        if ($e.Runs -eq '') { continue }
        if ($known) { if ($on[$name]) { $e.Running = 'yes' } else { $e.Running = 'no' } }
        Set-Aim $e ''
        if ((Get-BareName $e.Program) -eq 'svchost' -and (Get-PlaceOf $e.Program) -eq 'windows') {
            $dll = Get-Text $k 'ServiceDll'
            if ($dll -eq '') { $dll = Get-Text (Read-Key ($path + '\Parameters') -Quietly) 'ServiceDll' }
            $dll = Get-FullProgram (Expand-Names $dll '')
            if ($dll -ne '') { $e.Program = $dll; $e.Runs += '   which loads ' + $dll }
        }
        [void]$script:Still.Add($e)
    }
}

# Every task as @{ Name; Text; When }. An administrator may read the files;
# anybody else gets what schtasks.exe will show them.
function Get-TaskTexts {
    $top = [System.IO.Path]::Combine($script:System32, 'Tasks')
    $list = New-Object System.Collections.ArrayList
    if ($script:Elevated) {
        $stack = New-Object System.Collections.Stack
        $stack.Push((New-Object System.IO.DirectoryInfo($top)))
        while ($stack.Count -gt 0) {
            $dir = $stack.Pop()
            try {
                foreach ($d in $dir.GetDirectories()) { $stack.Push($d) }
                foreach ($f in $dir.GetFiles()) {
                    try { [void]$list.Add(@{ Name = $f.FullName.Substring($top.Length); Text = [System.IO.File]::ReadAllText($f.FullName); When = $f.LastWriteTimeUtc }) }
                    catch { Add-Unseen 'some scheduled tasks' }
                }
            } catch { Add-Unseen 'some scheduled tasks' }
        }
        if ($list.Count -gt 0) { return $list }
    }
    $text = (Invoke-Native ([System.IO.Path]::Combine($script:System32, 'schtasks.exe')) '/query /xml ONE' 60).StdOut
    $marks = [regex]::Matches($text, '(?m)^<!-- (\\.*?) -->\s*$')
    for ($i = 0; $i -lt $marks.Count; $i++) {
        $from = $marks[$i].Index + $marks[$i].Length
        $to = $text.Length
        if ($i + 1 -lt $marks.Count) { $to = $marks[$i + 1].Index }
        $one = $text.Substring($from, $to - $from) -replace '</Tasks>\s*$', ''
        [void]$list.Add(@{ Name = $marks[$i].Groups[1].Value; Text = $one; When = $null })
    }
    if (-not $script:Elevated) { Add-Unseen 'scheduled tasks of other people and some of Windows'' own' }
    return $list
}

function Find-StillTasks {
    Add-Unseen 'tasks hidden from the list'
    foreach ($t in @(Get-TaskTexts)) {
        $x = $null
        try { $x = [xml]($t.Text.TrimStart([char]0xFEFF).Trim() -replace '^<\?xml[^>]*\?>', '') } catch { Add-Unseen 'some scheduled tasks that are not written as they should be'; continue }
        $task = $x.DocumentElement
        $when = $t.When
        if ($null -eq $when) { $when = ConvertTo-TaskTime ([string]$task.RegistrationInfo.Date) }
        $who = ''
        $folder = ''
        foreach ($p in @($task.Principals.Principal)) {
            $who = [string]$p.UserId
            if ($who -eq '') { $who = [string]$p.GroupId }
            foreach ($u in $script:Users) { if ($u.Sid -and $u.Sid -eq $who) { $folder = $u.Folder } }
            if ($who.StartsWith('S-1-')) { $n = Resolve-Sid $who; if ($n) { $who = $n } }
            break
        }
        $base = @{
            Kind = 'task'; Name = $t.Name; Where = $script:SysRoot + '\System32\Tasks' + $t.Name; SetUp = $when; Account = $who
            Off = ([string]$task.Settings.Enabled).Trim() -eq 'false'; Hidden = ([string]$task.Settings.Hidden).Trim() -eq 'true'
        }
        foreach ($a in @($task.Actions.Exec)) {
            if ($null -eq $a) { continue }
            $cmd = ([string]$a.Command).Trim()
            if ($cmd.Contains(' ') -and -not $cmd.StartsWith('"')) { $cmd = '"' + $cmd + '"' }
            $e = Add-Entry $base
            $e.Runs = ($cmd + ' ' + ([string]$a.Arguments).Trim()).Trim()
            Set-Aim $e $folder
        }
        foreach ($c in @($task.Actions.ComHandler)) {
            if ($null -eq $c) { continue }
            $id = ([string]$c.ClassId).Trim()
            $e = Add-Entry $base
            $e.Runs = 'the component ' + $id
            $e.Program = Get-FullProgram (Expand-Names (Get-Text (Read-Key ('HKLM\SOFTWARE\Classes\CLSID\' + $id + '\InprocServer32') -Quietly) '') '')
            if ($e.Program -ne '') { $e.Runs += ', which is ' + $e.Program }
        }
    }
}

# Whether Task Manager was used to turn a start-up item off.
function Test-TurnedOff($Key, [string]$Name) {
    if ($null -eq $Key) { return $false }
    $v = $Key['=' + $Name]
    return ($v -is [byte[]]) -and $v.Length -gt 0 -and ($v[0] -band 1) -eq 1
}

function Find-StillRunKeys {
    $places = New-Object System.Collections.ArrayList
    foreach ($node in '', 'WOW6432Node\') { [void]$places.Add(@('HKLM\', $node, '', '')) }
    foreach ($u in $script:Users) { if ($u.Sid) { foreach ($node in '', 'WOW6432Node\') { [void]$places.Add(@(('HKU\' + $u.Sid + '\'), $node, $u.Name, $u.Folder)) } } }
    foreach ($p in $places) {
        $base = $p[0] + 'SOFTWARE\' + $p[1] + 'Microsoft\Windows\CurrentVersion\'
        $offName = $(if ($p[1]) { 'Run32' } else { 'Run' })
        $off = Read-Key ($p[0] + $script:KeyCV + '\Explorer\StartupApproved\' + $offName)
        foreach ($sub in 'Run', 'RunOnce', 'Policies\Explorer\Run') {
            $k = Read-Key ($base + $sub)
            if ($null -eq $k) { continue }
            foreach ($name in $k.names) {
                $cmd = Get-Text $k $name
                if ($cmd.Trim() -eq '') { continue }
                $e = Add-Entry @{ Kind = 'run'; Name = $name; Runs = $cmd; Where = $base + $sub; Account = $p[2]; Off = ($sub -eq 'Run' -and (Test-TurnedOff $off $name)) }
                Set-Aim $e $p[3]
            }
        }
    }
}

function Find-StillStartupFolders {
    $under = '\Microsoft\Windows\Start Menu\Programs\Startup'
    $places = New-Object System.Collections.ArrayList
    [void]$places.Add(@(([string]$env:ProgramData + $under), '', '', 'HKLM\'))
    foreach ($u in $script:Users) {
        if ($u.Folder) { [void]$places.Add(@(($u.Folder + '\AppData\Roaming' + $under), $u.Name, $u.Folder, $(if ($u.Sid) { 'HKU\' + $u.Sid + '\' } else { '' }))) }
    }
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }
    foreach ($p in $places) {
        $files = $null
        try { $files = (New-Object System.IO.DirectoryInfo($p[0])).GetFiles() }
        catch { if (-not (Test-NotFound $_)) { Add-Unseen 'startup folders of other people' }; continue }
        $off = $null
        if ($p[3]) { $off = Read-Key ($p[3] + $script:KeyCV + '\Explorer\StartupApproved\StartupFolder') }
        foreach ($f in $files) {
            if ($f.Name -eq 'desktop.ini') { continue }
            $e = Add-Entry @{ Kind = 'startup'; Name = $f.Name; Runs = $f.FullName; Where = $f.FullName; Account = $p[1]; SetUp = $f.CreationTimeUtc; Program = $f.FullName; Off = (Test-TurnedOff $off $f.Name) }
            if ($f.Extension -eq '.lnk') {
                try {
                    $lnk = $shell.CreateShortcut($f.FullName)     # reading one through the shell does not change it
                    if ($lnk.TargetPath) { $e.Runs = ('"' + $lnk.TargetPath + '" ' + $lnk.Arguments).Trim(); Set-Aim $e $p[2] }
                } catch { }
            } elseif ((Get-PersistRules).scripts -contains $f.Extension) { $e.Program = 'wscript.exe'; $e.Target = $f.FullName }
        }
    }
}

function Find-StillSignIn {
    $usual = @{ Shell = 'explorer.exe'; Userinit = $script:SysRoot + '\system32\userinit.exe,' }
    $places = New-Object System.Collections.ArrayList
    [void]$places.Add(@(('HKLM\' + $script:KeyNT + '\Winlogon'), '', '', @('Shell', 'Userinit', 'Taskman', 'AppSetup')))
    foreach ($u in $script:Users) { if ($u.Sid) { [void]$places.Add(@(('HKU\' + $u.Sid + '\' + $script:KeyNT + '\Winlogon'), $u.Name, $u.Folder, @('Shell'))) } }
    foreach ($p in $places) {
        $k = Read-Key $p[0]
        foreach ($name in $p[3]) {
            foreach ($part in (Get-Text $k $name).Split(',')) {
                if ($part.Trim() -eq '') { continue }
                $ordinary = [string]$usual[$name]
                $e = Add-Entry @{ Kind = 'winlogon'; Name = $name; Runs = $part.Trim(); Where = $p[0]; Value = $name; Usual = $ordinary; Account = $p[1] }
                Set-Aim $e $p[2]
                $own = Get-BareName $ordinary.TrimEnd(',')
                if ($own -eq '' -or (Get-BareName $e.Program) -ne $own -or (Get-PlaceOf $e.Program) -ne 'windows') { Add-Sign $e 'shell' }
                if ($e.Usual -eq '') { $e.Usual = 'nothing' }
            }
        }
    }
    foreach ($u in $script:Users) {
        if (-not $u.Sid) { continue }
        $path = 'HKU\' + $u.Sid + '\Environment'
        $cmd = Get-Text (Read-Key $path) 'UserInitMprLogonScript'
        if ($cmd -ne '') { Set-Aim (Add-Entry @{ Kind = 'logonscript'; Name = 'UserInitMprLogonScript'; Runs = $cmd; Where = $path; Account = $u.Name; Signs = @('logonscript') }) $u.Folder }
    }
}

function Find-StillReplaced {
    $r = Get-PersistRules
    foreach ($node in '', 'WOW6432Node\') {
        $base = 'HKLM\SOFTWARE\' + $node + 'Microsoft\Windows NT\CurrentVersion\'
        foreach ($name in (Get-Below (Read-Key ($base + 'Image File Execution Options')))) {
            $path = $base + 'Image File Execution Options\' + $name
            $k = $null
            $step = $script:StillStep
            $script:StillStep = 'whether ' + $name + ' is replaced by another program'
            try { $k = Read-Key $path } finally { $script:StillStep = $step }
            $cmd = Get-Text $k 'Debugger'
            if ($cmd.Trim() -eq '') { continue }
            $e = Add-Entry @{ Kind = 'debugger'; Name = $name; Runs = $cmd; Where = $path; Value = 'Debugger'; Signs = @('debugger') }
            if ($r.accessibility -contains $name) { Add-Sign $e 'access' }
            Set-Aim $e ''
        }
        foreach ($name in (Get-Below (Read-Key ($base + 'SilentProcessExit')))) {
            $path = $base + 'SilentProcessExit\' + $name
            $cmd = Get-Text (Read-Key $path) 'MonitorProcess'
            if ($cmd -ne '') { Set-Aim (Add-Entry @{ Kind = 'debugger'; Name = $name; Runs = $cmd; Where = $path; Value = 'MonitorProcess'; Signs = @('exit') }) '' }
        }
    }
    # The accessibility programs themselves can be swapped for a command prompt.
    $shells = @{}
    foreach ($name in 'cmd.exe', 'WindowsPowerShell\v1.0\powershell.exe') {
        try { $shells[(Get-FileSha256 ([System.IO.Path]::Combine($script:System32, $name)))] = $name.Substring($name.LastIndexOf('\') + 1) } catch { }
    }
    foreach ($name in $r.accessibility) {
        $hash = ''
        try { $hash = Get-FileSha256 ([System.IO.Path]::Combine($script:System32, $name)) } catch { continue }
        $path = $script:SysRoot + '\System32\' + $name
        $e = Add-Entry @{ Kind = 'swapped'; Name = $name; Runs = $path; Where = $path; Program = $path }
        if ($shells.ContainsKey($hash)) { Add-Sign $e 'access'; $e.Extra = 'The file is a copy of ' + $shells[$hash] + '.' }
    }
}

# A file that a part of Windows loads.
function Add-Loaded([string]$Kind, [string]$Name, [string]$Value, [string]$Where, [string[]]$Signs = @()) {
    $v = (Expand-Names $Value '').Trim().Trim('"')
    if ($v -eq '') { return $null }
    $e = Add-Entry @{ Kind = $Kind; Name = $Name; Runs = $Value; Where = $Where; Signs = $Signs }
    if ((Get-Ending $v) -eq '') { $v += '.dll' }
    $e.Program = Get-FullProgram $v
    if ($e.Program -eq '' -and -not $v.Contains('\')) { $e.Program = $script:SysRoot + '\System32\' + $v }
    return $e
}

function Find-StillAddOns {
    $r = Get-PersistRules
    foreach ($node in '', 'WOW6432Node\') {
        $path = 'HKLM\SOFTWARE\' + $node + 'Microsoft\Windows NT\CurrentVersion\Windows'
        $k = Read-Key $path
        foreach ($dll in ((Get-Text $k 'AppInit_DLLs') -split '[, ]+')) {
            if ($dll -eq '') { continue }
            $e = Add-Loaded 'appinit' ($dll.Substring($dll.LastIndexOf('\') + 1)) $dll $path @('everyprogram')
            $e.Value = 'AppInit_DLLs'
            $e.Off = (Get-Number $k 'LoadAppInit_DLLs') -ne 1
        }
        $path = 'HKLM\SOFTWARE\' + $node + 'Microsoft\Active Setup\Installed Components'
        foreach ($id in (Get-Below (Read-Key $path))) {
            $k = Read-Key ($path + '\' + $id)
            $cmd = Get-Text $k 'StubPath'
            if ($cmd -eq '') { continue }
            $name = Get-Text $k ''
            if ($name -eq '') { $name = $id }
            Set-Aim (Add-Entry @{ Kind = 'activesetup'; Name = $name; Runs = $cmd; Where = $path + '\' + $id; Off = ((Get-Number $k 'IsInstalled') -eq 0) }) ''
        }
    }
    $path = $script:KeyControl + '\Session Manager\AppCertDlls'
    $k = Read-Key $path
    if ($null -ne $k) {
        foreach ($name in $k.names) {
            $e = Add-Loaded 'appinit' $name (Get-Text $k $name) $path @('everyprogram')
            if ($null -ne $e) { $e.Value = $name }
        }
    }
    foreach ($s in @(@('\Lsa', 'Security Packages'), @('\Lsa\OSConfig', 'Security Packages'), @('\Lsa', 'Authentication Packages'), @('\Lsa', 'Notification Packages'), @('\SecurityProviders', 'SecurityProviders'))) {
        $path = $script:KeyControl + $s[0]
        foreach ($name in ((Get-Text (Read-Key $path) $s[1]) -split '[;,"]')) {
            $name = $name.Trim()
            if ($name -eq '') { continue }
            $e = Add-Loaded 'package' $name $name $path
            $e.Value = $s[1]
            if ($r.known.packages -notcontains ($name -replace '\.dll$', '')) { Add-Sign $e 'package' }
        }
    }
    foreach ($s in @(@('monitor', ($script:KeyControl + '\Print\Monitors'), 'Driver'), @('timeprovider', ($script:KeyServices + '\W32Time\TimeProviders'), 'DllName'))) {
        foreach ($name in (Get-Below (Read-Key $s[1]))) {
            $k = Read-Key ($s[1] + '\' + $name)
            $e = Add-Loaded $s[0] $name (Get-Text $k $s[2]) ($s[1] + '\' + $name)
            if ($null -ne $e) { $e.Off = $s[0] -eq 'timeprovider' -and (Get-Number $k 'Enabled') -eq 0 }
        }
    }
    $path = 'HKLM\SOFTWARE\Microsoft\NetSh'
    $k = Read-Key $path
    if ($null -ne $k) { foreach ($name in $k.names) { [void](Add-Loaded 'helper' $name (Get-Text $k $name) $path) } }
}

# COM servers that one person has: Windows takes them before the machine's own.
function Find-StillComponents {
    foreach ($u in $script:Users) {
        if (-not $u.Sid) { continue }
        foreach ($node in '', 'WOW6432Node\') {
            $base = 'HKU\' + $u.Sid + '_Classes\' + $node + 'CLSID'
            foreach ($id in (Get-Below (Read-Key $base))) {
                foreach ($server in 'InprocServer32', 'LocalServer32') {
                    $path = $base + '\' + $id + '\' + $server
                    $v = Get-Text (Read-Key $path -Quietly) ''
                    if ($v -eq '') { continue }
                    $e = Add-Entry @{ Kind = 'com'; Name = $id; Runs = $v; Where = $path; Account = $u.Name }
                    if ((Get-Ending $v.Trim('"')) -eq '.dll') { $e.Program = Get-FullProgram (Expand-Names $v $u.Folder) } else { Set-Aim $e $u.Folder }
                    $real = Get-FullProgram (Expand-Names (Get-Text (Read-Key ('HKLM\SOFTWARE\Classes\' + $node + 'CLSID\' + $id + '\' + $server) -Quietly) '') '')
                    if ((Get-PlaceOf $real) -eq 'windows' -and $real -ne $e.Program -and (Get-PlaceOf $e.Program) -ne 'windows') { Add-Sign $e 'replaces' }
                }
            }
        }
    }
}

function Find-StillWmi {
    $rows = Read-LiveTable 'wmi_subscriptions.csv'
    if ($null -eq $rows) { Add-Unseen 'WMI subscriptions'; return }
    foreach ($r in $rows) {
        $e = Add-Entry @{ Kind = 'wmi'; Name = $r.Consumer; Runs = $r.Runs; Where = ($r.Namespace + ' ' + $r.Class).Trim() }
        if ($e.Runs -eq '') { $e.Runs = $r.Class }
        if ($r.Filter -eq '') { $e.Off = $true } else { $e.Where += ', set off by ' + $r.Filter + ': ' + $r.Query }
        if (@('CommandLineEventConsumer', 'ActiveScriptEventConsumer') -contains $r.Class -and (Get-PersistRules).known.wmi -notcontains $e.Name) {
            Add-Sign $e 'wmi'
            if ($r.Class -eq 'CommandLineEventConsumer') { Set-Aim $e '' }
        }
    }
}

function Find-StillDownloads {
    $rows = Read-LiveTable 'bits_jobs.csv'
    if ($null -eq $rows) { Add-Unseen 'background downloads'; return }
    foreach ($r in $rows) {
        $e = Add-Entry @{ Kind = 'bits'; Name = $r.DisplayName; Runs = $r.NotifyCommand; Where = 'from ' + ($r.RemoteName -replace '\?[^\s;]*', '?(hidden)') + ' to ' + $r.LocalName; Account = $r.Owner; Value = $r.JobId; SetUp = (ConvertTo-TaskTime $r.Created) }
        if ($e.Runs -ne '') { Add-Sign $e 'bits'; Set-Aim $e '' }
    }
}

function Find-StillPolicyScripts {
    $places = New-Object System.Collections.ArrayList
    [void]$places.Add(@('HKLM\', '', '', 'Machine'))
    foreach ($u in $script:Users) { if ($u.Sid) { [void]$places.Add(@(('HKU\' + $u.Sid + '\'), $u.Name, $u.Folder, 'User')) } }
    foreach ($p in $places) {
        foreach ($when in 'Startup', 'Shutdown', 'Logon', 'Logoff') {
            $top = $p[0] + $script:KeyCV + '\Group Policy\Scripts\' + $when
            foreach ($gpo in (Get-Below (Read-Key $top))) {
                foreach ($n in (Get-Below (Read-Key ($top + '\' + $gpo)))) {
                    $path = $top + '\' + $gpo + '\' + $n
                    $k = Read-Key $path
                    $file = Get-Text $k 'Script'
                    if ($file -eq '') { continue }
                    $e = Add-Entry @{ Kind = 'policyscript'; Name = $when + ': ' + $file.Substring($file.LastIndexOf('\') + 1); Runs = ($file + ' ' + (Get-Text $k 'Parameters')).Trim(); Where = $path; Account = $p[1] }
                    if ($file.Contains('\')) { Set-Aim $e $p[2] } else { $e.Program = $script:SysRoot + '\System32\GroupPolicy\' + $p[3] + '\Scripts\' + $when + '\' + $file }
                }
            }
        }
    }
}

function Find-StillProfiles {
    $r = Get-PersistRules
    $places = New-Object System.Collections.ArrayList
    foreach ($dir in ($script:SysRoot + '\System32\WindowsPowerShell\v1.0'), ($script:SysRoot + '\SysWOW64\WindowsPowerShell\v1.0'), ([string]$env:ProgramFiles + '\PowerShell\7')) { [void]$places.Add(@($dir, '', $true)) }
    foreach ($u in $script:Users) {
        if (-not $u.Folder) { continue }
        foreach ($docs in '\Documents', '\OneDrive\Documents') { foreach ($kind in '\WindowsPowerShell', '\PowerShell') { [void]$places.Add(@(($u.Folder + $docs + $kind), $u.Name, $false)) } }
    }
    foreach ($p in $places) {
        foreach ($name in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1') {
            $path = $p[0] + '\' + $name
            $text = ''
            try { $text = [System.IO.File]::ReadAllText((Get-ReadPath $path)) }
            catch { if (-not (Test-NotFound $_)) { Add-Unseen 'PowerShell profiles of other people' }; continue }
            $e = Add-Entry @{ Kind = 'profile'; Name = $name; Runs = $path; Where = $path; Account = $p[1]; Program = $path }
            if ($p[2]) { Add-Sign $e 'profile' }
            if ($text -match $r.patterns.profile) { Add-Sign $e 'fetchesinside' }
            if ($text -match $r.patterns.encoded) { Add-Sign $e 'encoded' }
        }
    }
}

function Find-StillExtensions {
    $r = Get-PersistRules
    $joined = $false
    try { $joined = [bool](Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain } catch { }
    $places = New-Object System.Collections.ArrayList
    [void]$places.Add(@('HKLM\', ''))
    foreach ($u in $script:Users) { if ($u.Sid) { [void]$places.Add(@(('HKU\' + $u.Sid + '\'), $u.Name)) } }
    foreach ($p in $places) {
        foreach ($vendor in 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave', 'Chromium', 'Vivaldi', 'Opera Software\Opera') {
            $path = $p[0] + 'SOFTWARE\Policies\' + $vendor + '\ExtensionInstallForcelist'
            $k = Read-Key $path
            if ($null -eq $k) { continue }
            foreach ($n in $k.names) {
                $v = Get-Text $k $n
                $two = $v.Split([char[]]';', 2)
                $e = Add-Entry @{ Kind = 'extension'; Name = $two[0]; Value = $n; Runs = $v; Where = $path; Account = $p[1] }
                if (-not $joined) { Add-Sign $e 'forced' }
                if ($two.Count -gt 1) {
                    $store = $false
                    foreach ($rx in $r.known.stores) { if ($two[1] -match $rx) { $store = $true } }
                    if (-not $store) { Add-Sign $e 'forced'; Add-Sign $e 'forcedaway' }
                }
            }
        }
    }
}

function Find-StillSettings {
    $r = Get-PersistRules
    $rows = Read-LiveTable 'defender_status.csv'
    if ($null -ne $rows -and $rows.Count -eq 1) {
        $e = Add-Entry @{ Kind = 'defender'; Name = 'Real-time protection'; Runs = 'on'; Where = 'Windows Security' }
        if ($rows[0].RealTimeProtectionEnabled -eq 'False') {
            $e.Runs = 'off'
            $mode = [string]$rows[0].AMRunningMode
            if ($mode -eq '' -or $mode -eq 'Normal') { Add-Sign $e 'defenderoff' }
            else { $e.Extra = 'Defender says it is in this mode: ' + $mode + '. That is normal when another antivirus is installed.' }
        }
    } else { Add-Unseen 'whether Microsoft Defender is on' }
    $path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender'
    if ((Get-Number (Read-Key $path) 'DisableAntiSpyware') -eq 1) { [void](Add-Entry @{ Kind = 'defender'; Name = 'Turned off by a policy'; Runs = 'off'; Where = $path; Signs = @('defenderoff') }) }
    $rows = Read-LiveTable 'defender_exclusions.csv'
    if ($null -eq $rows) { Add-Unseen 'what Defender was told not to look at' }
    else {
        $list = New-Object System.Collections.ArrayList
        $odd = $false
        foreach ($x in $rows) {
            $v = [string]$x.Value
            if ($x.Type -ne 'Exclusion' -or $v -eq '') { continue }
            if ($v.StartsWith('N/A')) { Add-Unseen 'what Defender was told not to look at'; continue }
            [void]$list.Add($v)
            $p = (Expand-Names $v '').TrimEnd('\', '*')
            if ($p.Length -le 3 -or (Get-PlaceOf ($p + '\x')) -eq 'odd' -or $r.hosts -contains (Get-BareName $p) -or $p -eq 'exe' -or ((Get-PlaceOf $p) -eq 'odd' -and (Get-Ending $p) -ne '')) { $odd = $true }
        }
        if ($list.Count -gt 0) {
            $e = Add-Entry @{ Kind = 'defender'; Name = 'Exclusions'; Runs = (@($list | Sort-Object) -join '; '); Where = 'Windows Security'; Signs = @('excluded') }
            if ($odd) { Add-Sign $e 'excludedodd' }
        }
    }

    $ts = $script:KeyControl + '\Terminal Server'
    $pol = Read-Key 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $deny = Get-Number $pol 'fDenyTSConnections'
    if ($deny -lt 0) { $deny = Get-Number (Read-Key $ts) 'fDenyTSConnections' }
    if ($deny -eq 0) {
        $path = $ts + '\WinStations\RDP-Tcp'
        $e = Add-Entry @{ Kind = 'rdp'; Name = 'Remote Desktop'; Runs = 'on, and asks who somebody is first'; Where = $path }
        $nla = Get-Number $pol 'UserAuthentication'
        if ($nla -lt 0) { $nla = Get-Number (Read-Key $path) 'UserAuthentication' }
        if ($nla -eq 0) { $e.Runs = 'on, without Network Level Authentication'; Add-Sign $e 'rdp' }
    }
    $path = $script:KeyControl + '\SecurityProviders\WDigest'
    if ((Get-Number (Read-Key $path) 'UseLogonCredential') -eq 1) { [void](Add-Entry @{ Kind = 'wdigest'; Name = 'UseLogonCredential'; Runs = '1'; Where = $path; Signs = @('wdigest') }) }
    if ($null -ne (Read-Key ($script:KeyServices + '\sshd') -Quietly)) {
        $path = [string]$env:ProgramData + '\ssh\administrators_authorized_keys'
        $n = 0
        try { foreach ($line in [System.IO.File]::ReadAllLines($path)) { if ($line.Trim() -ne '' -and -not $line.Trim().StartsWith('#')) { $n++ } } }
        catch { if (-not (Test-NotFound $_)) { Add-Unseen 'the SSH keys of administrators' } }
        # How many, never the keys: a key can be used to follow a person.
        if ($n -gt 0) { [void](Add-Entry @{ Kind = 'sshkeys'; Name = 'administrators_authorized_keys'; Runs = (Format-Count $n 'key'); Where = $path; SetUp = [System.IO.File]::GetCreationTimeUtc($path); Signs = @('sshkeys') }) }
    }
}

function Get-FolderMade([string]$Path) {
    if ($Path -and [System.IO.Directory]::Exists($Path)) { try { return [System.IO.Directory]::GetCreationTimeUtc($Path) } catch { } }
    return $null
}

# When this Windows was put on the machine or last upgraded, or when the first
# person's folder was made if that is later: a Windows that was copied from an
# image keeps the image's date.
function Get-SetUpTime {
    $t = $null
    $n = Get-Number (Read-Key ('HKLM\' + $script:KeyNT)) 'InstallDate'
    if ($n -gt 0) { $t = (New-Object System.DateTime(1970, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc)).AddSeconds($n) }
    $first = $null
    foreach ($u in $script:Users) {
        $made = Get-FolderMade $u.Folder
        if ($null -ne $made -and ($null -eq $first -or $made -lt $first)) { $first = $made }
    }
    if ($null -ne $first -and ($null -eq $t -or $first -gt $t)) { return $first }
    return $t
}

function Find-StillAdmins {
    $r = Get-PersistRules
    $members = Read-LiveTable 'local_group_members.csv'
    $people = Read-LiveTable 'local_users.csv'
    if ($null -eq $members -or $null -eq $people) { Add-Unseen 'local administrators'; return }
    $admin = @{}
    foreach ($m in $members) { if ($m.GroupSID -eq 'S-1-5-32-544') { $admin[[string]$m.MemberSID] = $true } }
    $hidden = Read-Key ('HKLM\' + $script:KeyNT + '\Winlogon\SpecialAccounts\UserList')
    foreach ($u in $people) {
        if (-not $admin.ContainsKey([string]$u.SID)) { continue }
        $e = Add-Entry @{ Kind = 'account'; Name = $u.Name; Where = 'local group of administrators'; Account = $u.Name; Off = ($u.Disabled -eq 'True') }
        if ((Get-Number $hidden $u.Name) -eq 0 -or $u.Name.EndsWith('$')) { Add-Sign $e 'hiddenadmin' }
        # Windows does not say when an account was made. Its password is set
        # then, and its folder is made at the first sign-in.
        $set = ConvertTo-TaskTime ([string]$u.PasswordLastSet)
        $folder = Get-Text (Read-Key ('HKLM\' + $script:KeyNT + '\ProfileList\' + $u.SID) -Quietly) 'ProfileImagePath'
        $made = Get-FolderMade (Expand-Names $folder '')
        if ($null -ne $made) { $e.SetUp = $made } else { $e.SetUp = $set }
        $isNew = { param($t) $null -ne $t -and ($script:StillNow - $t).TotalDays -lt $r.RecentDays -and ($null -eq $script:StillSince -or ($t - $script:StillSince).TotalHours -gt 48) }
        if ((& $isNew $set) -and ($folder -eq '' -or (& $isNew $made))) { Add-Sign $e 'newadmin' }
    }
}

function Find-StillRemote {
    $r = Get-PersistRules
    $apps = New-Object System.Collections.ArrayList
    $bases = @('HKLM\SOFTWARE\', 'HKLM\SOFTWARE\WOW6432Node\')
    foreach ($u in $script:Users) { if ($u.Sid) { $bases += 'HKU\' + $u.Sid + '\SOFTWARE\' } }
    foreach ($base in $bases) {
        $top = $base + 'Microsoft\Windows\CurrentVersion\Uninstall'
        foreach ($id in (Get-Below (Read-Key $top))) {
            $k = Read-Key ($top + '\' + $id)
            $name = Get-Text $k 'DisplayName'
            if ($name -eq '') { continue }
            $set = $null
            $day = [datetime]::MinValue
            if ([datetime]::TryParseExact((Get-Text $k 'InstallDate'), 'yyyyMMdd', $script:Inv, [System.Globalization.DateTimeStyles]'AssumeLocal, AdjustToUniversal', [ref]$day)) { $set = $day }
            [void]$apps.Add(@{ Name = $name; Key = $top + '\' + $id; Place = (Get-Text $k 'InstallLocation').Trim('"'); Set = $set })
        }
    }
    $connected = @{}
    foreach ($c in @(Read-LiveTable 'tcp_connections.csv')) {
        if ($null -eq $c -or $c.State -ne 'Established' -or @('', '127.0.0.1', '::1') -contains $c.RemoteAddress) { continue }
        $connected[[string]$c.OwningProcess] = [string]$c.RemoteAddress
    }
    $own = @($script:Still)
    $bareNames = @{}
    foreach ($e in $own) { $bareNames[$e] = @((Get-BareName ([string]$e.Program)), (Get-BareName ([string]$e.Target))) }
    foreach ($t in $r.Tools) {
        $rx = '^(?:' + (@(foreach ($p in $t.exe) { [regex]::Escape($p).Replace('\*', '.*') }) -join '|') + ')$'
        $x = New-Entry @{ Kind = 'remote'; Name = $t.name; Running = 'no'; Signs = @($t.kind) }
        $found = $false
        $dates = New-Object System.Collections.ArrayList
        foreach ($e in $own) {
            if ($bareNames[$e][0] -notmatch $rx -and $bareNames[$e][1] -notmatch $rx) { continue }
            $e.Part = $t.name
            # A service that is only there to be started by hand is not a way
            # in yet, and some come with Windows.
            $manual = $e.Kind -eq 'service' -and $e.Running -ne 'yes' -and @($t.app).Count -eq 0 -and (Get-Number (Read-Key $e.Where) 'Start') -ne 2
            if ($e.Off -or $manual) { continue }
            $found = $true
            if ($x.Program -eq '') { $x.Program = Get-Subject $e; $x.Where = $e.Where; $x.Account = $e.Account }
            if ($null -ne $e.SetUp) { [void]$dates.Add($e.SetUp) }
        }
        $to = ''
        foreach ($p in $script:StillProcs) {
            if ((Get-BareName $p.Name) -notmatch $rx) { continue }
            $found = $true
            $x.Running = 'yes'
            if ($p.Path) { $x.Program = $p.Path }
            if ($connected.ContainsKey($p.Id)) { $to = $connected[$p.Id] }
        }
        foreach ($a in $apps) {
            foreach ($g in @($t.app)) {
                if ($a.Name -notmatch ('^' + [regex]::Escape($g).Replace('\*', '.*') + '$')) { continue }
                $found = $true
                if ($x.Where -eq '') { $x.Where = $a.Key }
                if ($x.Program -eq '') { $x.Runs = $a.Place }
                if ($null -ne $a.Set) { [void]$dates.Add($a.Set) }
            }
        }
        if (-not $found) { continue }
        if ($x.Program -ne '') { $x.Runs = $x.Program }
        if ($x.Where -eq '') { $x.Where = $x.Program }
        if ($dates.Count -gt 0) { $x.SetUp = @($dates | Sort-Object)[0] }
        if ($to -ne '') { $x.Extra = $r.words.connected.Replace('{to}', $to) } elseif ($x.Running -eq 'yes') { $x.Extra = $r.words.running }
        [void]$script:Still.Add($x)
    }
}

# Finds out about the file behind each entry: whether it is there, when it was
# made and who signed it.
function Set-FileFacts {
    $r = Get-PersistRules
    # Before Windows 10, PowerShell does not look in the catalogues that sign
    # Windows' own files, and all of them would seem to be unsigned.
    $catalogues = $false
    try { $catalogues = (Get-AuthenticodeSignature -LiteralPath ([System.IO.Path]::Combine($script:System32, 'spoolsv.exe'))).Status -eq 'Valid' } catch { }
    $on = @{}
    foreach ($p in $script:StillProcs) { if ($p.Path) { $on[$p.Path] = $true } }
    $facts = @{}
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($e in $script:Still) {
        $s = Get-Subject $e
        $place = Get-PlaceOf $s
        if ($place -eq '' -or $e.Exists -ne '') { continue }
        if (-not $facts.ContainsKey($s)) {
            $f = @{ Exists = ''; Signed = 'unknown'; Signer = ''; Made = $null }
            $facts[$s] = $f
            if (Test-OwnDisk $s) {
                $read = Get-ReadPath $s
                $info = New-Object System.IO.FileInfo($read)
                if ($info.Exists) {
                    $f.Exists = 'yes'
                    $f.Made = $info.CreationTimeUtc
                    # Not one a cloud drive would have to fetch, and not a file of an app from the
                    # Store: those are signed as a package, in a folder only Windows writes to.
                    if (([int]$info.Attributes -band 0x401000) -eq 0 -and $s -notlike '?:\Program Files\WindowsApps\*' -and $watch.Elapsed.TotalSeconds -lt 120) {
                        try {
                            $sig = Get-AuthenticodeSignature -LiteralPath $read
                            if ($sig.Status -eq 'Valid') {
                                $f.Signed = 'yes'
                                $f.Signer = $sig.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                            } elseif ($catalogues -or $place -ne 'windows') { $f.Signed = 'no' }
                        } catch { }
                    }
                } else {
                    # "Not there" and "may not be seen" are told apart by asking for its attributes.
                    try { [void][System.IO.File]::GetAttributes($read); $f.Exists = 'yes' } catch { if (Test-NotFound $_) { $f.Exists = 'no'; $f.Signed = '' } }
                }
            }
        }
        $f = $facts[$s]
        $e.Exists = $f.Exists
        $e.Signed = $f.Signed
        $e.Signer = $f.Signer
        if ($null -eq $e.SetUp) { $e.SetUp = $f.Made }
        if ($e.Running -eq '' -and $e.Kind -ne 'service' -and $e.Kind -ne 'driver' -and $e.Program -ne '' -and $r.hosts -notcontains (Get-BareName $e.Program)) { if ($on[$e.Program]) { $e.Running = 'yes' } else { $e.Running = 'no' } }
    }
    if ($watch.Elapsed.TotalSeconds -ge 120) { Add-Unseen 'the signatures of some programs (it took too long)' }
}

# Runs the whole check. Returns @{ List; Looked; Away; Screen }.
function Get-Still {
    $script:Still = New-Object System.Collections.ArrayList
    $script:Unseen = New-Object System.Collections.ArrayList
    $script:Users = New-Object System.Collections.ArrayList
    $script:StillNow = [System.DateTime]::UtcNow
    $loaded = @(Get-LoadedUserSids)
    foreach ($p in @(Get-UserProfiles)) {
        if ($p.Sid -notlike 'S-1-5-21-*' -and $p.Sid -notlike 'S-1-12-1-*') { continue }
        if ($loaded -contains $p.Sid) { [void]$script:Users.Add(@{ Sid = $p.Sid; Name = (Resolve-Sid $p.Sid); Folder = $p.Path }) }
        else { Add-Unseen 'the registry of people who are not signed in'; [void]$script:Users.Add(@{ Sid = ''; Name = ''; Folder = $p.Path }) }
    }
    $script:StillProcs = @()
    try { $script:StillProcs = @(foreach ($p in (Get-CimInstance -ClassName Win32_Process)) { @{ Id = [string]$p.ProcessId; Name = [string]$p.Name; Path = [string]$p.ExecutablePath } }) }
    catch { Add-Unseen 'which programs are running' }
    $script:StillStep = 'people''s settings'
    $script:StillSince = Get-SetUpTime
    $looked = New-Object System.Collections.ArrayList
    $steps = @(
        @('services and drivers', 'Find-StillServices'), @('scheduled tasks', 'Find-StillTasks'), @('start-up entries', 'Find-StillRunKeys'),
        @('startup folders', 'Find-StillStartupFolders'), @('sign-in programs', 'Find-StillSignIn'), @('replaced programs', 'Find-StillReplaced'),
        @('add-ons to Windows', 'Find-StillAddOns'), @('people''s own components', 'Find-StillComponents'), @('WMI subscriptions', 'Find-StillWmi'),
        @('background downloads', 'Find-StillDownloads'), @('policy scripts', 'Find-StillPolicyScripts'), @('PowerShell profiles', 'Find-StillProfiles'),
        @('browser add-ons set by policy', 'Find-StillExtensions'), @('security settings', 'Find-StillSettings'), @('administrators', 'Find-StillAdmins'),
        @('remote access programs', 'Find-StillRemote')
    )
    try {
        foreach ($s in $steps) {
            $script:StillStep = $s[0]
            $had = $script:Still.Count
            try { [void](& $s[1]) } catch { Add-Unseen $s[0]; Add-CollectionError 'Still set to run' $s[0] (Get-ErrText $_) }
            [void]$looked.Add(('{0} ({1})' -f $s[0], ($script:Still.Count - $had)))
        }
        Set-FileFacts
    } finally {
        foreach ($k in $script:BaseKeys.Values) { $k.Dispose() }
        $script:BaseKeys = @{}
    }
    $list = @(Get-Ranked $script:Still $script:StillNow $script:StillSince)
    return @{ List = $list; Looked = $looked; Away = $script:Unseen; Screen = @(Get-ScreenList $list $looked $script:Unseen $script:StillNow) }
}

# Runs the check, adds every entry to the collection and returns the list to show.
function Save-Still {
    $s = Get-Still
    Save-Table -File 'persistence.csv' -Columns $script:PersistColumns -Rows @(foreach ($e in $s.List) { Get-EntryRow $e }) -Source 'services, tasks, start-up entries and the other places programs start from, as they are on the running machine'
    $n = @{ first = 0; look = 0; ordinary = 0 }
    foreach ($e in $s.List) { $n[$e.Rank]++ }
    $note = 'What is still set to run: {0} to look at first, {1} worth a look, {2} ordinary. Live/persistence.csv lists them.' -f $n.first, $n.look, $n.ordinary
    if ($s.Away.Count -gt 0) { $note += ' Could not be read: ' + (@($s.Away) -join ', ') + '.' }
    [void]$script:Notes.Add($note)
    Write-Host ('  {0} entries, {1} that stand out' -f $s.List.Count, ($n.first + $n.look))
    if (-not $script:SystemRootDrive) { $s.Screen += 'This is about the machine the tool ran on, not about what is on drive ' + $script:DriveLetter + ':.' }
    return $s.Screen
}

# Whether this window was opened for this script alone, by a double click or
# "Run with PowerShell": it closes when the script ends.
function Test-OwnWindow {
    try {
        if ([System.Console]::IsInputRedirected -or [System.Console]::IsOutputRedirected) { return $false }
        $line = [System.Environment]::CommandLine
        if ($line -notmatch [regex]::Escape($script:ToolName) -or $line -match '-noe[a-z]*\b') { return $false }
        $me = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId=' + $PID)
        $parent = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId=' + $me.ParentProcessId)
        return $parent.Name -eq 'explorer.exe'
    } catch { return $false }
}

# ---------------------------------------------------------------------------
# collection.json and the zip
# ---------------------------------------------------------------------------

function Write-Manifest([string]$Path, [hashtable]$Info) {
    $nl = "`r`n"
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('{' + $nl)
    [void]$sb.Append('  "tool": ' + (ConvertTo-JsonText $script:ToolName) + ',' + $nl)
    [void]$sb.Append('  "version": ' + (ConvertTo-JsonText $script:ToolVersion) + ',' + $nl)
    [void]$sb.Append('  "host": ' + (ConvertTo-JsonText $Info.Host) + ',' + $nl)
    [void]$sb.Append('  "startedUtc": ' + (ConvertTo-JsonText $Info.StartedUtc) + ',' + $nl)
    [void]$sb.Append('  "endedUtc": ' + (ConvertTo-JsonText $Info.EndedUtc) + ',' + $nl)
    [void]$sb.Append('  "elevated": ' + $(if ($Info.Elevated) { 'true' } else { 'false' }) + ',' + $nl)
    $pairs = foreach ($k in ($Info.Parameters.Keys | Sort-Object)) {
        $v = $Info.Parameters[$k]
        if ($v -is [bool]) { '"' + $k + '": ' + $(if ($v) { 'true' } else { 'false' }) }
        elseif ($v -is [int]) { '"' + $k + '": ' + $v.ToString($script:Inv) }
        else { '"' + $k + '": ' + (ConvertTo-JsonText ([string]$v)) }
    }
    [void]$sb.Append('  "parameters": {' + (@($pairs) -join ', ') + '},' + $nl)
    $notes = foreach ($n in $script:Notes) { '    ' + (ConvertTo-JsonText ([string]$n)) }
    [void]$sb.Append('  "notes": [' + $nl + (@($notes) -join (',' + $nl)) + $nl + '  ],' + $nl)

    # What the file listing left out: how many, and the first 50 of each.
    if ($null -ne $script:Listing) {
        $l = $script:Listing
        $skipped = [long]$l.Links + $l.Cloud + $l.Unknown + $l.Unreadable
        [void]$sb.Append('  "listing": {"files": ' + ([long]$l.Files).ToString($script:Inv) + ', "foldersSkipped": ' + $skipped.ToString($script:Inv) +
            ', "foldersSkippedBy": {"link": ' + $l.Links + ', "cloud": ' + $l.Cloud + ', "unknownReparsePoint": ' + $l.Unknown + ', "unreadable": ' + $l.Unreadable +
            '}, "filesFailed": ' + $l.FilesFailed + ',' + $nl)
        foreach ($part in @('foldersSkippedFirst', $l.FolderPaths, ','), @('filesFailedFirst', $l.FilePaths, '')) {
            $items = foreach ($x in $part[1]) { '      {"path": ' + (ConvertTo-JsonText $x.Path) + ', "reason": ' + (ConvertTo-JsonText $x.Reason) + '}' }
            [void]$sb.Append('    "' + $part[0] + '": [' + $nl + (@($items) -join (',' + $nl)) + $nl + '    ]' + $part[2] + $nl)
        }
        [void]$sb.Append('  },' + $nl)
    }

    [void]$sb.Append('  "files": [' + $nl)
    $i = 0
    foreach ($f in $script:Files) {
        $line = '    {"path": ' + (ConvertTo-JsonText $f.Path) + ', "source": ' + (ConvertTo-JsonText $f.Source) +
        ', "size": ' + ([long]$f.Size).ToString($script:Inv) + ', "sha256": ' + (ConvertTo-JsonText $f.Sha256) +
        ', "method": ' + (ConvertTo-JsonText $f.Method)
        if ($f.ModifiedUtc) { $line += ', "modifiedUtc": ' + (ConvertTo-JsonText $f.ModifiedUtc) }
        if ($f.Note) { $line += ', "note": ' + (ConvertTo-JsonText $f.Note) }
        $line += '}'
        $i++
        if ($i -lt $script:Files.Count) { $line += ',' }
        [void]$sb.Append($line + $nl)
    }
    [void]$sb.Append('  ],' + $nl)

    [void]$sb.Append('  "errors": [' + $nl)
    $i = 0
    foreach ($e in $script:Errors) {
        $line = '    {"step": ' + (ConvertTo-JsonText $e.Step)
        if ($e.Target) { $line += ', "target": ' + (ConvertTo-JsonText $e.Target) }
        $line += ', "message": ' + (ConvertTo-JsonText $e.Message) + '}'
        $i++
        if ($i -lt $script:Errors.Count) { $line += ',' }
        [void]$sb.Append($line + $nl)
    }
    [void]$sb.Append('  ],' + $nl)
    $left = foreach ($x in $script:NotCollected) { '    {"source": ' + (ConvertTo-JsonText $x.Source) + ', "reason": ' + (ConvertTo-JsonText $x.Reason) + '}' }
    [void]$sb.Append('  "notCollected": [' + $nl + (@($left) -join (',' + $nl)) + $nl + '  ],' + $nl)
    $rows = foreach ($l in $Info.Looked) {
        if ($null -eq $l) { continue }
        $line = '    {"id": ' + (ConvertTo-JsonText $l.Id) + ', "found": ' + $l.Found + ', "copied": ' + $l.Copied + ', "bytes": ' + ([long]$l.Bytes).ToString($script:Inv)
        if ($l.Unreadable -gt 0) { $line += ', "unreadable": ' + $l.Unreadable }
        if ($l.Skipped -ne '') { $line += ', "skipped": ' + (ConvertTo-JsonText $l.Skipped) }
        $line + '}'
    }
    [void]$sb.Append('  "looked": [' + $nl + (@($rows) -join (',' + $nl)) + $nl + '  ]' + $nl + '}' + $nl)
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), $script:Utf8)
}

# Zips a folder with System.IO.Compression directly. Compress-Archive is not
# used: it is slow and, in Windows PowerShell 5.1, stops at 2 GB per file.
# Entry names use forward slashes and keep each file's modified time.
# If it fails, the unfinished zip is removed. CreateNew means an error for a
# zip that is already there, so only one made here can ever be removed.
function Write-Zip([string]$Folder, [string]$ZipPath) {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $base = $Folder.TrimEnd('\')
    $count = 0
    $done = $false
    $fs = New-Object System.IO.FileStream($ZipPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create, $false)
        try {
            $stack = New-Object 'System.Collections.Generic.Stack[string]'
            $stack.Push($base)
            while ($stack.Count -gt 0) {
                $dir = $stack.Pop()
                $di = New-Object System.IO.DirectoryInfo((Get-LongPath $dir))
                # Files first, so collection.json at the top is the first entry.
                foreach ($f in @($di.GetFiles() | Sort-Object Name)) {
                    $full = $dir + '\' + $f.Name
                    $name = $full.Substring($base.Length + 1).Replace('\', '/')
                    $entry = $zip.CreateEntry($name, [System.IO.Compression.CompressionLevel]::Optimal)
                    try { $entry.LastWriteTime = New-Object System.DateTimeOffset($f.LastWriteTimeUtc.Ticks, [System.TimeSpan]::Zero) } catch { }
                    $es = $entry.Open()
                    try {
                        $in = New-Object System.IO.FileStream((Get-LongPath $full), [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read, 1048576)
                        try { $in.CopyTo($es, 1048576) } finally { $in.Dispose() }
                    } finally { $es.Dispose() }
                    $count++
                }
                foreach ($d in @($di.GetDirectories() | Sort-Object Name -Descending)) { $stack.Push($dir + '\' + $d.Name) }
            }
        } finally { $zip.Dispose() }
        $done = $true
    } finally {
        try { $fs.Dispose() }
        finally {
            if (-not $done) {
                try { [System.IO.File]::Delete($ZipPath) }
                catch { Write-Warning ('INCOMPLETE and could not be removed, do not use it: ' + $ZipPath) }
            }
        }
    }
    return $count
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

# The full path of the output folder. PowerShell also has paths that are not
# folders, such as HKLM:\x; those are refused.
function Resolve-OutFolder([string]$Path) {
    if ($Path -eq '') { $Path = (Get-Location -PSProvider FileSystem).ProviderPath }
    $provider = $null
    $psDrive = $null
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$psDrive)
    if ($provider.Name -ne 'FileSystem') { throw ('"{0}" is not a folder on a drive or share' -f $Path) }
    return $full
}

function Invoke-Main {
    $started = [System.DateTime]::UtcNow
    Reset-Collection
    $script:Started = $started

    $letter = $Drive.Trim().TrimEnd('\', '/').TrimEnd(':')
    if ($letter -notmatch '^[A-Za-z]$') {
        Write-Host ('-Drive: "{0}" is not a drive letter.' -f $Drive)
        return 2
    }
    $script:DriveLetter = $letter.ToUpperInvariant()
    $script:Root = $script:DriveLetter + ':\'
    # Only the drive Windows is running from has its hives loaded in the registry.
    # On any other drive, reg save would save this system's hives, not that drive's.
    $script:IsLiveRoot = [string]::Equals($script:Root, ([string]$env:SystemDrive + '\'), [System.StringComparison]::OrdinalIgnoreCase)
    $script:IncludeSecrets = [bool]$IncludeSecrets
    $script:IncludeToolSettings = [bool]$IncludeToolSettings
    $script:IncludeScreens = [bool]$IncludeScreens
    $script:SkipStrange = [bool]$NoStrange
    $script:SkipListing = [bool]$NoListing
    $script:OnlyLive = [bool]$LiveOnly
    $script:SkipPersist = [bool]$NoPersist
    $script:WebLogDays = $WebDays
    $script:WebLogMaxMB = $WebMaxMB
    $script:SystemRootDrive = $script:IsLiveRoot
    $script:TranscriptFolder = ''
    if ($script:IsLiveRoot) { try { $script:TranscriptFolder = Get-TranscriptFolder } catch { } }
    $script:Elevated = Test-Elevated

    if (-not $Quiet -and -not [System.Console]::IsOutputRedirected) {
        Write-Host ''
        Write-Host $script:Banner
        Write-Host ('  {0} {1}   reads only, changes nothing on purpose' -f $script:ToolName, $script:ToolVersion)
    }

    $hostName = [string]$env:COMPUTERNAME
    if ($hostName -eq '') { $hostName = [System.Environment]::MachineName }
    $hostSafe = $hostName -replace '[^A-Za-z0-9._-]', '_'
    $base = '{0}_{1}Z' -f $hostSafe, $started.ToString('yyyyMMdd-HHmmss', $script:Inv)

    try {
        $outDir = Resolve-OutFolder $Out
        [void][System.IO.Directory]::CreateDirectory($outDir)
        # Never build on top of an earlier collection: pick a name that is free.
        $name = $base
        $n = 1
        while ([System.IO.Directory]::Exists([System.IO.Path]::Combine($outDir, $name)) -or [System.IO.File]::Exists([System.IO.Path]::Combine($outDir, $name + '.zip'))) {
            $n++
            $name = '{0}-{1}' -f $base, $n
        }
        $base = $name
        $script:Stage = [System.IO.Path]::Combine($outDir, $base)
        $script:LiveDir = [System.IO.Path]::Combine($script:Stage, 'Live')
        [void][System.IO.Directory]::CreateDirectory($script:LiveDir)
    } catch {
        Write-Host ('Cannot use the output folder: ' + (Get-ErrText $_))
        return 1
    }

    Write-Host ('{0} {1}: host {2}, drive {3}:, started {4}' -f $script:ToolName, $script:ToolVersion, $hostName, $script:DriveLetter, $started.ToString('yyyy-MM-ddTHH:mm:ssZ', $script:Inv))
    if (-not $script:Elevated) {
        Write-Warning 'Not running as administrator. Collecting what can be read; locked and protected files will be missing. Run from an administrator prompt for a full collection.'
    }
    if ($script:Wow64) {
        Write-Warning 'This is a 32-bit PowerShell on 64-bit Windows. It works, but a 64-bit PowerShell is the one to use.'
    }
    $missing = 'This script does not collect $MFT or the change journal ($UsnJrnl:$J): they need raw volume reads. Use trawl-collect.exe for those.'
    [void]$script:Notes.Add($missing)
    [void]$script:Notes.Add('Read-only collection. Not collected as files: documents, Recycle Bin $R contents, memory.')
    if (-not $script:IncludeSecrets) { [void]$script:Notes.Add('SAM and SECURITY were not collected (they hold password hashes; use -IncludeSecrets to include them).') }

    try { Invoke-LiveCollection } catch { Add-CollectionError 'Live data' '' (Get-ErrText $_) }

    if ($LiveOnly) {
        [void]$script:Notes.Add('-LiveOnly: no file listing and no file copies.')
    } else {
        if ($NoListing) {
            [void]$script:Notes.Add('-NoListing: the file listing (Live/files.csv) was skipped.')
        } else {
            Write-Host 'File listing:'
            Invoke-Step ('Listing every file on ' + $script:Root + ' (slow)') {
                $r = Write-FileListing $script:Root ([System.IO.Path]::Combine($script:LiveDir, 'files.csv')) ([bool]$NoCloud)
                $script:Listing = $r
                Register-LiveFile 'files.csv' ('every file on ' + $script:Root + ' (junctions, symbolic links and mount points are not entered)')
                Write-Host ('  {0} files listed' -f $r.Files)
                if ($r.Unreadable -gt 0) { Add-CollectionError 'File listing' $script:Root ('{0} folders could not be read, so what is in them is missing from the listing; see "listing"' -f $r.Unreadable) }
                if ($r.FilesFailed -gt 0) { Add-CollectionError 'File listing' $script:Root ('{0} files could not be described and are missing from the listing; see "listing"' -f $r.FilesFailed) }
                if ($r.Unknown -gt 0) { Add-CollectionError 'File listing' $script:Root ('{0} folders are reparse points of a kind that could not be read, and were not entered; see "listing"' -f $r.Unknown) }
                if ($r.Cloud -gt 0) { [void]$script:Notes.Add(('-NoCloud: {0} cloud folders, and everything in them, are not in the file listing.' -f $r.Cloud)) }
            }
        }
        try { Invoke-FileCollection } catch { Add-CollectionError 'Files' '' (Get-ErrText $_) }
    }

    # Last, when every record is already on the disk of the output folder.
    $still = @()
    if (-not $NoPersist) {
        Write-Host 'What is still set to run:'
        try { $still = @(Save-Still) } catch { Add-CollectionError 'Still set to run' '' (Get-ErrText $_); Write-Host '  not checked; see collection.json' }
    }

    $info = @{
        Host = $hostName
        StartedUtc = $started.ToString('yyyy-MM-ddTHH:mm:ssZ', $script:Inv)
        EndedUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', $script:Inv)
        Elevated = $script:Elevated
        Parameters = @{
            out = $outDir; drive = $script:DriveLetter; includeSecrets = [bool]$IncludeSecrets; includeToolSettings = [bool]$IncludeToolSettings
            liveOnly = [bool]$LiveOnly; noZip = [bool]$NoZip; noListing = [bool]$NoListing; noCloud = [bool]$NoCloud
            includeScreens = [bool]$IncludeScreens; strange = -not [bool]$NoStrange; webDays = [int]$WebDays; webMaxMb = [int]$WebMaxMB; persist = -not [bool]$NoPersist
        }
    }
    try { Remove-Unrecorded } catch { }
    $looked = @()
    try { $looked = @(Get-Looked) } catch { Add-CollectionError 'Counting' '' (Get-ErrText $_) }
    $info.Looked = $looked
    try { Write-Manifest ([System.IO.Path]::Combine($script:Stage, 'collection.json')) $info }
    catch {
        Write-Host ('collection.json could not be written: ' + (Get-ErrText $_))
        return 1
    }

    $exit = 0
    $result = $script:Stage
    if (-not $NoZip) {
        $zipPath = [System.IO.Path]::Combine($outDir, $base + '.zip')
        try {
            Write-Host 'Zipping ...'
            [void](Write-Zip $script:Stage $zipPath)
            $result = $zipPath
            # The folder was only a staging area; the zip is the collection.
            try { Remove-Folder $script:Stage }
            catch { Write-Warning ('The working folder could not be removed: ' + $script:Stage) }
        } catch {
            $exit = 1
            Write-Warning ('The zip could not be written (' + (Get-ErrText $_) + '). The collection is left as a folder.')
        }
    }

    Write-Host ''
    Write-Host 'What was picked up:'
    try { foreach ($line in @(Get-Summary $looked)) { Write-Host $line } } catch { }
    Write-Host ''
    $size = [long]0
    foreach ($f in $script:Files) { $size += $f.Size }
    Write-Host ('{0}, {1} of evidence, {2} noted in collection.json' -f (Format-Count $script:Files.Count 'file'), (Format-Size $size), (Format-Count $script:Errors.Count 'problem'))
    if ($script:NotCollected.Count -gt 0) { Write-Host ('{0} left out on purpose: see notCollected in collection.json' -f (Format-Count $script:NotCollected.Count 'thing')) }
    Write-Host $missing
    Write-Host ('Wrote ' + $result)
    if ($still.Count -gt 0) {
        Write-Host ''
        foreach ($line in $still) { Write-Host $line }
        $beside = [System.IO.Path]::Combine($outDir, $base + '-still-running.txt')
        try {
            [System.IO.File]::WriteAllText($beside, (($still -join "`r`n") + "`r`n"), $script:Utf8)
            Write-Host ('This list is also in ' + $beside)
        } catch { Write-Host ('This list could not be written to a file: ' + (Get-ErrText $_)) }
        Write-Host ''
    }
    Write-Host 'The collection holds sensitive data. Handle it as evidence.'
    return $exit
}

# Dot-sourcing the script (". .\Collect-Trawl.ps1") only defines the
# functions above; the tests use that. Run normally, it collects.
if ($MyInvocation.InvocationName -eq '.') { return }
if ($List) { Write-Catalogue; exit 0 }
$code = @(Invoke-Main)
if (-not $Quiet -and (Test-OwnWindow)) { [void](Read-Host 'Press Enter to close this window') }
exit [int]$code[$code.Count - 1]
