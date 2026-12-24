# Trawl collectors

Two small tools that gather evidence from a Windows machine into one zip that
Trawl can read. Use them only on machines you are authorised to examine.

Both read, and write only to the output folder. Nothing is installed and
nothing is uploaded. They make no deliberate changes to the machine, but
running anything on a live machine leaves traces, and a few steps can cause
network traffic: see "Side effects" and "Network traffic" below.

| | `Collect-Trawl.ps1` | `trawl-collect.exe` |
| --- | --- | --- |
| Needs | Windows PowerShell 5.1 or PowerShell 7, no modules | nothing (one file, Go standard library only) |
| Live data (`Live\`) | yes | yes, by running the script, which is built into it |
| File listing | `Live\files.csv` | `$MFT`, which holds every file, and deleted ones |
| Change journal `$J` | no | yes |
| What is still set to run | yes | yes |
| Locked files | shadow copy (`esentutl /vss`), then `reg save` | read from the raw volume |

Use the exe when you can. Use the script where you cannot run a program you
brought with you, or when you are not an administrator and still want a file
listing.

## How to run

Open an **administrator** prompt. Write the output to a drive other than the
one you are collecting from if you can: an external drive or a network share.

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Collect-Trawl.ps1 -Out E:\case\host1
trawl-collect.exe -out E:\case\host1
```

Without administrator rights both tools say so and collect what they can read.
That leaves out `$MFT`, `$J`, the registry hives and most other locked files.

Both print what they do, then a short summary by group, then what is still set
to run on the machine (see below), and the path of the zip. Opened with a double
click, the window waits for Enter at the end so that the list can be read.

| Program | Script | |
| --- | --- | --- |
| `-out <folder>` | `-Out <folder>` | where to write; default: the current folder |
| `-drive C` | `-Drive C` | the drive to collect from |
| `-list` | `-List` | print what is picked up, in groups, and stop |
| `-secrets` | `-IncludeSecrets` | also the SAM and SECURITY hives |
| `-tool-settings` | `-IncludeToolSettings` | also settings that can hold saved passwords; see "Left out unless you ask" |
| `-screens` | `-IncludeScreens` | also the Remote Desktop picture cache |
| `-strange=false` | `-NoStrange` | no small files from unusual folders |
| `-web-days 60` | `-WebDays 60` | web server logs written in the last 60 days; 0 for all |
| `-web-max-mb 2048` | `-WebMaxMB 2048` | at most this much of them, the newest first; 0 for no limit |
| `-persist=false` | `-NoPersist` | no check of what is still set to run |
| `-quiet` | `-Quiet` | no picture at the start, no waiting for a key at the end |
| `-live=false` | | do not run the script for live data |
| `-max-evtx-mb N` | | skip any one event log larger than N MB; 0 for no limit |
| `-version` | | print the version |
| | `-LiveOnly` | only the live data: no listing, no file copies |
| | `-NoListing` | skip `Live\files.csv`, the slow part |
| | `-NoCloud` | leave cloud folders (OneDrive and the like) out of `Live\files.csv` |
| | `-NoZip` | leave the collection as a folder |

The program exits with 0 when it wrote a collection, even if some files were
missing, 2 when it could collect nothing, and 1 when the zip could not be
written (the unfinished zip is then left, and the program says so). The script
exits with 0 when it wrote a collection, 2 when `-Drive` is not a drive letter,
and 1 when the output folder could not be used or the zip could not be written.
In that last case it removes the unfinished zip and leaves the collection as a
folder.

The script works in a folder next to the zip and removes it once the
zip is written, so allow about twice the size of the collection in free space.

To build the program (Go 1.21 or later, no downloads):

```
go build -trimpath -o trawl-collect.exe .
```

## What is still set to run

At the end both tools look at everything that starts by itself on the running
machine and list what stands out, at most 12 items: "Look at first", then "Worth
a look". Each says what it is, where it is set, why it stands out, when it was
set up and how to turn it off by hand.

**It only reads.** Nothing is disabled, stopped or removed, and the tools never
offer to. The command to turn something off is text for you to decide about.
Check with whoever looks after the machine first, and keep the zip: turning
something off changes the evidence.

It looks at services and drivers, scheduled tasks, Run keys, startup folders,
Winlogon, programs put in place of others (`Image File Execution Options`,
`SilentProcessExit`, the accessibility programs), AppInit and AppCert DLLs, LSA
packages, print monitors, netsh helpers, time providers, Active Setup, sign-in
scripts, each person's own COM components, WMI subscriptions, background
downloads, Group Policy scripts, PowerShell profiles and browser add-ons set by
policy. Then remote access programs and tunnels, installed or running, and
settings that matter now: Defender off or told to ignore folders, Remote Desktop
without Network Level Authentication, WDigest, hidden or new administrators, and
SSH keys of administrators.

An entry is judged by several signs together: the folder, the signature, whether
it starts a script or a command in code, how new it is, whether its file is gone,
whether it copies the name of a part of Windows. Something signed, in Program
Files and with nothing else odd is not listed. A remote access program is listed
even when it is signed, because only you know whether it is yours. The signs,
their points and the words are in `persist.json`.

- All of it, the ordinary entries too, is in `Live\persistence.csv`: `Rank`
  (`first`, `look`, `ordinary`), `Kind`, `Name`, `Runs`, `Where`, `Account`,
  `SetUpUtc`, `Signed`, `Running`, `Why`, `TurnOff`. The website reads these names.
- The list on the screen is also written beside the zip, as
  `<zip name>-still-running.txt`.
- Passwords, keys and tokens in a command are replaced with `(hidden)`. That is
  done by pattern, so read the list before you pass it on.
- `SetUpUtc` is when the registry key or task file was last written, or when the
  file was made. A machine that was set up in the last days has only new things on
  it, so what came within two days of that does not count as new.
- **An empty list does not mean the machine is clean.** The list ends with what
  was looked at and what could not be read. Without administrator rights that is
  the tasks and registry of other people and what Defender was told to ignore.
- The script cannot see when a registry key was written, or tasks that were hidden
  from Windows' own list. The program sees both, the second only as an administrator.
- The program does the check in a second copy of itself, so that a fault in it
  cannot damage the zip. Signatures are checked without asking the network
  whether a certificate was withdrawn.

## What it picks up

This table is made from `targets.json`, the one list both tools work from. `C:`
stands for the drive you chose, `*` for any name and `**` for everything below.
Most machines have only some of these. The few that every Windows has are
reported when they are missing.

<!-- made from targets.json: start -->

### The machine as it is now

What is running, connected and signed in at this moment?

| What | Where | Why |
| --- | --- | --- |
| System and time zone | `Live\system.csv` | Says which Windows this is, when it last started and which time zone its clock is in. |
| Running programs | `Live\processes.csv` | Shows every program that is running, what started it and the full command it was started with. |
| Network connections | `Live\tcp_connections.csv`<br>`Live\udp_listeners.csv`<br>`Live\netstat.txt` | Shows which addresses the machine is talking to right now, and which program is doing it. |
| People signed in | `Live\sessions.txt` | Shows who is signed in, and whether they are at the machine or connected from elsewhere. |
| Services | `Live\services.csv` | Services start by themselves, so an unwanted program often hides as one. |
| Scheduled tasks | `Live\scheduled_tasks.csv` | Tasks run programs at set times, which is a common way to come back after a restart. |
| Programs that start by themselves | `Live\autoruns.csv` | Lists what starts when the machine does or when somebody signs in. |
| WMI subscriptions | `Live\wmi_subscriptions.csv` | These run a command by themselves when something happens, and the usual lists of start-up items leave them out. |
| Background downloads | `Live\bits_jobs.csv` | Windows can be told to fetch a file in the background and to run a command when it arrives. |
| Accounts and administrators | `Live\local_users.csv`<br>`Live\local_group_members.csv` | Shows accounts that should not exist, and who is an administrator or may use Remote Desktop. |
| Shared folders and who is using them | `Live\smb_shares.csv`<br>`Live\smb_sessions.csv`<br>`Live\smb_open_files.csv` | Shows what this machine shares, and who has files open over the network. |
| Microsoft Defender | `Live\defender_status.csv`<br>`Live\defender_detections.csv`<br>`Live\defender_exclusions.csv` | Shows whether the antivirus was on, what it found and what it was told to ignore. |
| Shadow copies | `Live\shadow_copies.csv` | These are older copies of the drive; ransomware usually deletes them, so none can mean something. |
| Installed software | `Live\installed_software.csv` | Shows programs that were installed, such as a remote access tool nobody asked for. |
| Recent name lookups | `Live\dns_cache.csv`<br>`Live\dns_cache.txt` | Shows internet names this machine looked up a short time ago. |
| Firewall rules | `Live\firewall_rules.csv` | Shows openings that were made to let something in or out. |
| Network adapters | `Live\network_adapters.csv` | Gives the addresses of this machine, to match it with records from others. |
| Mapped drives | `Live\mapped_drives.csv` | Shows which other machines each person had folders open on. |
| USB drives that were plugged in | `Live\usb_storage.csv` | Shows USB drives this machine has seen, one way files leave. |
| Remote Desktop settings | `Live\rdp_settings.csv` | Shows whether Remote Desktop was on, on which port and how well it was protected. |

### Every file on the drive

Which files are here, which were here, and what changed?

| What | Where | Why |
| --- | --- | --- |
| The file table ($MFT) (program only) | `C:\$MFT` | Lists every file on the drive with its times, and many that were deleted. |
| A listing of every file (script only) | `Live\files.csv` | Lists every file with its size and times, for when the file table cannot be read. |
| The change journal ($J) (program only) | `C:\$Extend\$UsnJrnl:$J` | Records files being made, renamed and deleted, often for the last few days or weeks. |
| Recycle Bin records | `C:\$Recycle.Bin\*\$I*` | Says what was put in the Recycle Bin, from where and when; the deleted files themselves are not taken. |

### Programs that ran

Which programs were run, when, and by whom?

| What | Where | Why |
| --- | --- | --- |
| Prefetch | `C:\Windows\Prefetch\*.pf` | Windows keeps one of these for most programs that ran, with the last eight times. |
| Amcache | `C:\Windows\AppCompat\Programs\Amcache.hve`<br>`C:\Windows\AppCompat\Programs\Amcache.hve.LOG1`<br>`C:\Windows\AppCompat\Programs\Amcache.hve.LOG2` | Lists programs that were on this machine with a fingerprint of each, even after they were deleted. |
| SRUM | `C:\Windows\System32\sru\SRUDB.dat` | Counts how much each program sent and received over about the last month, which can show data leaving. |
| Program launch lists | `C:\Windows\appcompat\pca\*.txt` | Windows 11 writes down programs that were started by hand, with the time. |
| .NET program names | `C:\Users\*\AppData\Local\Microsoft\CLR_*\*.log`<br>`C:\Users\*\AppData\Local\Microsoft\CLR_*\UsageLogs\*.log`<br>`C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\CLR_*\*.log`<br>and 3 more | Each file is named after a .NET program that ran, and many attack tools are .NET programs. |
| Crash reports | `C:\ProgramData\Microsoft\Windows\WER\ReportArchive\*\Report.wer`<br>`C:\ProgramData\Microsoft\Windows\WER\ReportQueue\*\Report.wer`<br>`C:\Users\*\AppData\Local\Microsoft\Windows\WER\ReportArchive\*\Report.wer`<br>`C:\Users\*\AppData\Local\Microsoft\Windows\WER\ReportQueue\*\Report.wer` | When a program crashes Windows notes its path and time, and attack tools crash often. |

### Sign-ins and events

Who signed in, from where, and what did Windows record?

| What | Where | Why |
| --- | --- | --- |
| Event logs | `C:\Windows\System32\winevt\Logs\*.evtx` | The diary Windows keeps: sign-ins, new services, antivirus warnings and much more. |
| User Access Logging (servers) | `C:\Windows\System32\LogFiles\Sum\*.mdb` | A server notes which account used it from which address, for up to three years. |
| Firewall log | `C:\Windows\System32\LogFiles\Firewall\pfirewall*` | Lists connections that were allowed or refused, if somebody had turned this on. |

### The registry

How is Windows set up, and what has each person used?

| What | Where | Why |
| --- | --- | --- |
| System registry | `C:\Windows\System32\config\SYSTEM`<br>`C:\Windows\System32\config\SYSTEM.LOG1`<br>`C:\Windows\System32\config\SYSTEM.LOG2`<br>and 3 more | Holds the settings of the machine, with its services, installed programs and USB drives. |
| Each person's registry | `C:\Users\*\NTUSER.DAT`<br>`C:\Users\*\NTUSER.DAT.LOG1`<br>`C:\Users\*\NTUSER.DAT.LOG2`<br>and 3 more | Shows which folders and programs each person opened, and what starts when they sign in. |
| Registry with password hashes **only with `-secrets` or `-IncludeSecrets`** | `C:\Windows\System32\config\SAM`<br>`C:\Windows\System32\config\SAM.LOG1`<br>`C:\Windows\System32\config\SAM.LOG2`<br>and 3 more | Holds local accounts and their password hashes, so it is only taken when asked for. |

### What people opened and typed

Which files were opened, and which commands were typed?

| What | Where | Why |
| --- | --- | --- |
| Recent files and jump lists | `C:\Users\*\AppData\Roaming\Microsoft\Windows\Recent\**` | Windows makes a shortcut for each file a person opens, and keeps it after the file is gone. |
| PowerShell history | `C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt` | The commands each person typed into PowerShell, in order. |
| PowerShell transcripts | `C:\Users\*\Documents\PowerShell_transcript*.txt`<br>`C:\Users\*\Documents\20*\PowerShell_transcript*.txt`<br>`C:\Users\*\OneDrive*\Documents\PowerShell_transcript*.txt`<br>and 7 more | Commands together with what they answered, if somebody had turned this on; the folder set by policy is looked in too. |
| Windows Timeline | `C:\Users\*\AppData\Local\ConnectedDevicesPlatform\*\ActivitiesCache.db`<br>`C:\Users\*\AppData\Local\ConnectedDevicesPlatform\*\ActivitiesCache.db-wal` | Lists programs and files each person used, and for how long. |
| Pieces of Remote Desktop screens **only with `-screens` or `-IncludeScreens`** | `C:\Users\*\AppData\Local\Microsoft\Terminal Server Client\Cache\*` | Small pictures of the screens of machines this one connected to, so they are only taken when asked for. |

### Web browsers

Which sites were visited, and what was downloaded?

| What | Where | Why |
| --- | --- | --- |
| History of Chrome, Edge and their relatives | `C:\Users\*\AppData\Local\*\User Data\*\History`<br>`C:\Users\*\AppData\Local\*\*\User Data\*\History`<br>`C:\Users\*\AppData\Local\*\*\*\User Data\*\History`<br>and 4 more | Sites and downloads from Chrome, Edge, Brave, Opera, Vivaldi, Arc, Comet and any other browser built the same way. |
| History of Firefox and its relatives | `C:\Users\*\AppData\Roaming\*\Profiles\*\places.sqlite`<br>`C:\Users\*\AppData\Roaming\*\Profiles\*\places.sqlite-wal`<br>`C:\Users\*\AppData\Roaming\*\*\Profiles\*\places.sqlite`<br>and 7 more | Sites, bookmarks and downloads from Firefox, LibreWolf, Waterfox, Zen, Pale Moon and Tor Browser. |
| Bookmarks | `C:\Users\*\AppData\Local\*\User Data\*\Bookmarks`<br>`C:\Users\*\AppData\Local\*\*\User Data\*\Bookmarks`<br>`C:\Users\*\AppData\Local\*\*\*\User Data\*\Bookmarks`<br>and 4 more | Sites a person saved, which can include a file sharing or web mail account. |
| Browser extensions | `C:\Users\*\AppData\Local\*\User Data\*\Extensions\*\*\manifest.json`<br>`C:\Users\*\AppData\Local\*\*\User Data\*\Extensions\*\*\manifest.json`<br>`C:\Users\*\AppData\Local\*\*\*\User Data\*\Extensions\*\*\manifest.json`<br>and 7 more | Says what each browser add-on is and what it is allowed to do, because a bad one can read every page. |

### Remote access tools

Who could control this machine from elsewhere, and when did they?

| What | Where | Why |
| --- | --- | --- |
| AnyDesk | `C:\ProgramData\AnyDesk\ad_svc.trace`<br>`C:\ProgramData\AnyDesk\ad.trace`<br>`C:\ProgramData\AnyDesk\connection_trace.txt`<br>and 8 more | Shows who connected with AnyDesk, from which address, and which files were copied. |
| TeamViewer | `C:\Program Files*\TeamViewer\Connections_incoming.txt`<br>`C:\Program Files*\TeamViewer\TeamViewer*_Logfile*.log`<br>`C:\Users\*\AppData\Roaming\TeamViewer\Connections.txt`<br>`C:\Users\*\AppData\Roaming\TeamViewer\TeamViewer*_Logfile*.log` | Shows who connected with TeamViewer, when, and for how long. |
| ScreenConnect | `C:\Program Files*\ScreenConnect\App_Data\Session.db`<br>`C:\Program Files*\ScreenConnect\App_Data\Session.db-wal`<br>`C:\Windows\Temp\ScreenConnect\*\*.ps1`<br>and 3 more | Shows sessions on a ScreenConnect server, and scripts that were sent to this machine through it. |
| Splashtop | `C:\Program Files*\Splashtop\Splashtop Remote\Server\log\*.txt`<br>`C:\Program Files*\Splashtop\Splashtop Remote\Server\log\*.log`<br>`C:\ProgramData\Splashtop\Temp\log\*.txt`<br>`C:\ProgramData\Splashtop\Temp\log\*.log` | Shows who connected with Splashtop, and which files were copied. |
| RustDesk | `C:\Users\*\AppData\Roaming\RustDesk\log\*.log`<br>`C:\Users\*\AppData\Roaming\RustDesk\log\*\*.log`<br>`C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\log\*.log`<br>`C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\log\*\*.log` | Shows when RustDesk was running and connected. |
| HopToDesk | `C:\Users\*\AppData\Roaming\HopToDesk\*.log`<br>`C:\Users\*\AppData\Roaming\HopToDesk\config\*.log`<br>`C:\Users\*\AppData\Roaming\HopToDesk\log\*.log`<br>and 3 more | Shows when HopToDesk was running and connected. |
| Atera | `C:\Program Files*\ATERA Networks\AteraAgent\log.txt`<br>`C:\Program Files*\ATERA Networks\AteraAgent\Packages\*\log.txt` | Shows commands that were sent to this machine through Atera, with their answers. |
| SimpleHelp | `C:\ProgramData\JWrapper-*\*.log`<br>`C:\ProgramData\JWrapper-*\logs\*.log`<br>`C:\Users\*\AppData\Roaming\JWrapper-*\*.log`<br>and 2 more | Shows when SimpleHelp was running, a tool several ransomware groups have used. |
| MeshAgent and Tactical RMM | `C:\Program Files*\Mesh Agent\*.log`<br>`C:\Program Files*\TacticalAgent\*.log`<br>`C:\ProgramData\TacticalRMM\*.txt`<br>`C:\ProgramData\TacticalRMM\*.log` | Shows when these free remote management tools were running. |
| NetSupport Manager | `C:\Program Files*\NetSupport\NetSupport Manager\*.log`<br>`C:\ProgramData\NetSupport\*.log`<br>`C:\ProgramData\NetSupport\*\*.log` | Shows use of NetSupport, a school and office tool that is often misused. |
| LogMeIn and GoTo | `C:\ProgramData\LogMeIn\*.log`<br>`C:\ProgramData\LogMeIn\Logs\*`<br>`C:\Users\*\AppData\Local\Temp\LogMeInLogs\**`<br>and 2 more | Shows who connected with LogMeIn, GoToAssist or GoTo Resolve. |
| Level | `C:\Program Files*\Level\*.log` | Shows when somebody watched the screen or opened a terminal with Level. |
| Action1 | `C:\Windows\Action1\action1_log_*.log` | Shows connections and commands sent through Action1. |
| Zoho Assist | `C:\Program Files*\ZohoMeeting\UnAttended\ZohoMeeting\log\*.log`<br>`C:\Program Files*\ZohoMeeting\UnAttended\ZohoMeeting\log\*.txt`<br>`C:\Program Files*\ZohoMeeting\UnAttended\ZohoMeeting\logs\*.log`<br>and 9 more | Shows when Zoho Assist was running and connected. |
| UltraViewer | `C:\Program Files*\UltraViewer\ConnectionLog.Log`<br>`C:\Program Files*\UltraViewer\UltraViewerService_log.txt`<br>`C:\Users\*\AppData\Roaming\UltraViewer\*.log`<br>`C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\UltraViewer\*.log` | Shows who connected with UltraViewer, a tool common in fake support calls. |
| DWAgent | `C:\ProgramData\DWAgent*\*.log*`<br>`C:\Program Files*\DWAgent\*.log*` | Shows when DWAgent was running and connected. |
| Remote Utilities and RMS | `C:\Program Files*\Remote Utilities - Host\Logs\rut_log_*.html`<br>`C:\ProgramData\Remote Utilities\Logs\rut_log_*.html`<br>`C:\ProgramData\Remote Utilities\install.log`<br>and 3 more | Shows who connected with Remote Utilities or its Russian twin, and when it was installed. |
| Ammyy Admin | `C:\ProgramData\AMMYY\*.log` | Shows who connected with Ammyy Admin, an old tool still used in fake support calls. |
| Supremo | `C:\ProgramData\SupremoRemoteDesktop\Log\*.log`<br>`C:\Users\*\AppData\Local\Temp\SupremoRemoteDesktop\Log\*.log` | Shows who connected with Supremo, and which files were copied. |
| VNC and Radmin | `C:\ProgramData\RealVNC-Service\vncserver.log*`<br>`C:\Users\*\AppData\Local\RealVNC\vnc*.log*`<br>`C:\ProgramData\TightVNC\Server\Logs\*.log`<br>and 4 more | Shows who connected with RealVNC, TightVNC, UltraVNC or Radmin. |
| Quick Assist | `C:\Users\*\AppData\Local\Temp\QuickAssist\EBWebView\*\History`<br>`C:\Users\*\AppData\Local\Temp\RemoteHelp\EBWebView\*\History` | Shows when somebody was let in with the help tool that comes with Windows. |
| Tunnels | `C:\ProgramData\Tailscale\*.txt`<br>`C:\ProgramData\Tailscale\Logs\*.txt`<br>`C:\ProgramData\Tailscale\Logs\*.log`<br>and 3 more | Tailscale and cloudflared open a private way in past the firewall, and their logs say when. |
| Other remote tools | `C:\Windows\Temp\FleetDeck\*.log`<br>`C:\ProgramData\Syncro\logs\*.log`<br>`C:\ProgramData\GetSupportService*\Logs\*.log`<br>and 15 more | FleetDeck, Syncro, N-able, Datto, Parsec, NinjaOne, ITarian, ISL, Getscreen, Xeox, Kaseya and eHorus. |
| SSH known machines and keys | `C:\Users\*\.ssh\known_hosts`<br>`C:\Users\*\.ssh\authorized_keys`<br>`C:\ProgramData\ssh\administrators_authorized_keys`<br>and 2 more | Shows which machines were reached with SSH and who may sign in to this one; private keys are never taken. |
| Saved Remote Desktop connections **only with `-tool-settings` or `-IncludeToolSettings`** | `C:\Users\*\Documents\*.rdp`<br>`C:\Users\*\Desktop\*.rdp` | Names machines a person connected to, but can hold a saved password. |
| Settings of remote access tools **only with `-tool-settings` or `-IncludeToolSettings`** | `C:\ProgramData\AnyDesk\*.conf`<br>`C:\Users\*\AppData\Roaming\AnyDesk\*.conf`<br>`C:\Program Files*\ScreenConnect Client*\system.config`<br>and 25 more | Often names the server that controlled this machine, but can hold passwords or tokens that still work. |

### Files coming and going

Could files have been copied out or brought in?

| What | Where | Why |
| --- | --- | --- |
| Logs of copying tools | `C:\Users\*\AppData\Local\Mega Limited\MEGAsync\logs\*.log`<br>`C:\Users\*\AppData\Roaming\FreeFileSync\Logs\*.html`<br>`C:\Users\*\AppData\Local\GoodSync\GoodSync-*.log`<br>`C:\Users\*\.azcopy\*.log` | Lists files that MEGA, FreeFileSync, GoodSync or AzCopy copied somewhere. |
| Settings of copying tools **only with `-tool-settings` or `-IncludeToolSettings`** | `C:\Users\*\AppData\Roaming\rclone\rclone.conf`<br>`C:\Users\*\.config\rclone\rclone.conf`<br>`C:\Users\*\AppData\Roaming\WinSCP.ini`<br>and 2 more | Says where rclone, WinSCP or FileZilla could send files, but can hold passwords or tokens that still work. |
| Background downloads | `C:\ProgramData\Microsoft\Network\Downloader\qmgr*`<br>`C:\ProgramData\Microsoft\Network\Downloader\edb*.log` | Windows can download files quietly in the background, and attackers use the same service. |
| Addresses Windows fetched by itself | `C:\Users\*\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData\*`<br>`C:\Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData\*`<br>`C:\Windows\SysWOW64\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData\*`<br>`C:\Windows\ServiceProfiles\*\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData\*` | Holds addresses fetched with certutil, a built-in tool often misused to download programs. |
| Device log | `C:\Windows\INF\setupapi.dev.log`<br>`C:\Windows\INF\setupapi.dev.*.log` | Notes the first time each USB drive or other device was plugged in. |

### Ways to stay on a machine

What was set up to run again, or changed to stay hidden?

| What | Where | Why |
| --- | --- | --- |
| What is still set to run | `Live\persistence.csv` | Lists everything that is set to start by itself, with the few that stand out at the top and how to turn each one off. |
| Scheduled task files | `C:\Windows\System32\Tasks\**` | Each file is one task: what it runs, when, and who made it. |
| Older scheduled tasks | `C:\Windows\Tasks\*.job`<br>`C:\Windows\Tasks\SchedLgU.txt`<br>`C:\Windows\SchedLgU.txt` | Tasks made the old way, and the log of when they ran. |
| Startup folders | `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\*`<br>`C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*` | Anything here runs when somebody signs in; programs are named, not copied. |
| WMI repository | `C:\Windows\System32\wbem\Repository\OBJECTS.DATA`<br>`C:\Windows\System32\wbem\Repository\INDEX.BTR`<br>`C:\Windows\System32\wbem\Repository\MAPPING*.MAP` | Windows can be told to run something whenever an event happens, and that is written only here. |
| Group Policy scripts | `C:\Windows\System32\GroupPolicy\Machine\Scripts\**`<br>`C:\Windows\System32\GroupPolicy\User\Scripts\**`<br>`C:\Windows\System32\GroupPolicyUsers\*\User\Scripts\**` | Scripts set to run at start-up or sign-in; programs are named, not copied. |
| Hosts file | `C:\Windows\System32\drivers\etc\hosts` | Can send a well-known internet name to the wrong place, or block antivirus updates. |

### Antivirus

What did Microsoft Defender see?

| What | Where | Why |
| --- | --- | --- |
| Microsoft Defender log | `C:\ProgramData\Microsoft\Windows Defender\Support\MPLog-*.log` | A long record of programs Defender looked at, with their paths, kept for months. |
| Microsoft Defender detections | `C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory\**` | One record for each thing Defender caught; the caught files themselves are not taken. |

### Web servers

Did somebody break in through a website on this machine?

| What | Where | Why |
| --- | --- | --- |
| IIS logs (servers) | `C:\inetpub\logs\LogFiles\*.log`<br>`C:\inetpub\logs\LogFiles\*\*.log`<br>`C:\inetpub\logs\wmsvc\*\*.log`<br>`C:\Windows\System32\LogFiles\W3SVC*\*.log` | Every request to a website on this machine; folders named in the IIS settings are looked in too. |
| Refused web requests (servers) | `C:\Windows\System32\LogFiles\HTTPERR\*.log` | Web requests Windows turned away before they reached a website. |
| Apache logs (servers) | `C:\xampp\apache\logs\*log*`<br>`C:\xampp\php\logs\*log*`<br>`C:\wamp*\logs\*log*`<br>and 4 more | Every request to an Apache website, XAMPP and WAMP included; logs named in httpd.conf are looked for too. |
| nginx logs (servers) | `C:\nginx*\logs\*log*`<br>`C:\Program Files*\nginx*\logs\*log*`<br>`C:\tools\nginx*\logs\*log*` | Every request to an nginx website; logs named in nginx.conf are looked for too. |
| Tomcat logs (servers) | `C:\Tomcat*\logs\*log*`<br>`C:\apache-tomcat*\logs\*log*`<br>`C:\xampp\tomcat\logs\*log*`<br>and 2 more | Requests to and errors from Java websites. |
| Exchange web logs (servers) | `C:\Program Files\Microsoft\Exchange Server\V15\Logging\HttpProxy\*\*.log`<br>`C:\Program Files\Microsoft\Exchange Server\V15\Logging\ECP\Server\*.log`<br>`C:\Program Files\Microsoft\Exchange Server\V15\Logging\ECP\Activity\*.log`<br>and 3 more | Requests to a mail server, where several well-known break-ins started. |
| A listing of web pages with code in them (script only) (servers) | `Live\web_pages.csv` | Names, sizes and times of the script pages of each website, because an added one can be a back door. |
| Settings of web servers (servers) **only with `-tool-settings` or `-IncludeToolSettings`** | `C:\Windows\System32\inetsrv\config\applicationHost.config`<br>`C:\xampp\apache\conf\httpd.conf`<br>`C:\wamp*\bin\apache\*\conf\httpd.conf`<br>and 8 more | Says which websites there are and where their logs go, but can hold passwords. |

### Strange places

Were scripts or text files left where they do not belong?

| What | Where | Why |
| --- | --- | --- |
| Small text and script files in unusual folders | `C:\*`<br>`C:\ProgramData\*`<br>`C:\Users\Public\**`<br>and 9 more | Attackers often leave tools, notes and output in these folders; only files up to 1 MB are taken, and deleted files are not. |
| Scripts in temporary folders | `C:\Users\*\AppData\Local\Temp\*` | A script in a temporary folder is often the first thing a bad download ran. |

<!-- made from targets.json: end -->

## What is collected

Live data, one file each under `Live\`, CSV in UTF-8 with times in UTC. The
exceptions are `sessions.txt`, which is what `quser` prints, in local time, and
`scheduled_tasks.csv` on systems too old for `Get-ScheduledTask`.

- `system.csv`: host, Windows version, boot time, time zone
- `processes.csv`: command line, parent, path, start time, owner
- `tcp_connections.csv`, `udp_listeners.csv`: with the owning process
- `sessions.txt`: who is signed in (`quser`)
- `services.csv`, `scheduled_tasks.csv`. A task's `Registered` date is free text
  written by whoever made the task. One with no time zone is taken as local time
  and converted; text that is not a date is left as it is. `LastRunTime` is
  empty for a task that has never run.
- `autoruns.csv`: Run and RunOnce keys for the machine and each loaded user,
  startup folders, Winlogon shell and userinit
- `wmi_subscriptions.csv`, `bits_jobs.csv`: commands that run when something
  happens, and background downloads
- `persistence.csv`: see "What is still set to run"
- `local_users.csv`, `local_group_members.csv` (Administrators and Remote
  Desktop Users)
- `smb_shares.csv`, `smb_sessions.csv`, `smb_open_files.csv`
- `defender_status.csv`, `defender_detections.csv`, `defender_exclusions.csv`
- `shadow_copies.csv`, `installed_software.csv`, `dns_cache.csv`
- `firewall_rules.csv`: the enabled rules, read from the registry
- `network_adapters.csv`, `mapped_drives.csv`, `usb_storage.csv`,
  `rdp_settings.csv`. Mapped drives are the ones set to reconnect, read from the
  registry of each loaded user; one mapped for a single session is not listed.

The script also writes `Live\files.csv` (`Path,Size,Created,Modified,Accessed`):
every file on the drive, files only. Junctions, symbolic links and mount points
are not entered. Cloud folders are, unless you give `-NoCloud`. The `listing`
part of `collection.json` counts every folder that was skipped, by reason, and
every file that could not be described, and names the first 50 of each.

Files keep their original paths under `C\`. With each registry hive come its
`.LOG1` and `.LOG2` files, which hold the newest changes.

### Web server logs

Where the logs are is read from the settings of IIS (`applicationHost.config`),
Apache and nginx, in memory: those files can hold passwords, so they are only
copied when you ask for tool settings. Logs from the last 60 days are taken, the
newest first, up to 2 GB in all. What is left out for age or size is named under
`notCollected`. The script also lists, and does not copy, the pages with code in
them from each site's folder (`Live\web_pages.csv`).

### Unusual folders

Small text and script files (1 MB each, 50 MB in all) directly in `C:\`,
`C:\ProgramData`, `C:\Users\Public`, `C:\Windows\Temp`, `C:\PerfLogs` and the like,
and scripts in each person's temporary folder. Programs, archives and documents
there are never copied: the file listing has their names. A file whose name says
it holds a password or a key is named under `notCollected` and not opened.

### Left out unless you ask

With `-IncludeToolSettings` or `-tool-settings`: the settings of remote access
programs, of copying tools (`rclone.conf`, `WinSCP.ini`, FileZilla) and of web
servers, and `*.rdp` files directly in each person's Documents and Desktop. They
show where files could have been sent and which machines were reached. They are
off by default because they can hold saved passwords or tokens that still work,
for systems you may have no authority over. Take them when you need them and are
allowed to have them.

With `-IncludeScreens` or `-screens`: the Remote Desktop picture cache, small
pieces of the screens of machines this one connected to.

When you do not ask, the tools still look. Each one that is there is named on the
screen and under `notCollected` in `collection.json`: its path only, and it is
not opened. Without administrator rights other users' folders cannot be looked
in; those are listed under `errors`. Documents and Desktop folders that were
moved, to OneDrive for example, are not looked in for `*.rdp` files.

Only the program collects:

- `C\$MFT`: the whole master file table
- `C\$Extend\$J`: the change journal. The empty space at its start is left
  out, and `collection.json` says how many bytes that was.

## Zip layout

```
<HOST>_<yyyyMMdd-HHmmss>Z.zip
  collection.json
  Live/processes.csv ...
  C/$MFT
  C/$Extend/$J
  C/Windows/Prefetch/...
  C/Users/<name>/NTUSER.DAT ...
```

`collection.json` lists the tool and version, the host, start and end in UTC,
whether the run was elevated, the parameters, every file (path in the zip,
original path, size, SHA-256, modified time, how it was read) and everything
that failed. A modified time that is not known is left out. `notCollected` lists
files that were seen and left out on purpose, with the reason. `looked` has one
entry for each item of `targets.json`: `id`, `found`, `copied`, `bytes`,
`unreadable` when a place could not be looked in, and `skipped` with the reason
when it was not looked for. So "not there" and "could not be read" can be told
apart.
How a file was read is one of `copy`, `raw-ntfs`, `esentutl-vss`, `reg-save`
or `generated`. A hive saved with `reg save` is a clean rewrite by the
registry, not the bytes on disk, and has no log files with it.

File times inside the zip are UTC. The zip format cannot hold a date before
1980 or after 2107, so there such a file has the time of the run instead.
`collection.json` has the real one.

## What is not collected

- No documents as files: nothing from Documents, Desktop or Downloads (except
  `*.rdp` files when you ask for tool settings) and no mail.
- From browsers, only the history, the bookmarks and what each add-on says about
  itself. Never `Cookies`, `Login Data`, `Web Data`, `Local State`, `key4.db`,
  `logins.json` or the cache, whatever switches you use.
- No SSH private keys as files.
- Nothing from the Recycle Bin as files except the `$I` records. The deleted
  files themselves (`$R`) are never copied.
- **But `$MFT` holds the contents of very small files.** NTFS keeps a file of up
  to roughly 700 bytes inside its `$MFT` record. So `C\$MFT`, which only the
  program collects, contains the full contents of small documents, scripts, keys
  and `$R` files, including some that were deleted. It is left as it was read,
  because blanking it would change the evidence. A small `rclone.conf`, `.rdp`
  file or SSH private key can be in there too, whatever switches you use.
- No memory.
- SAM and SECURITY are left out unless you ask (`-IncludeSecrets`,
  `-secrets`). They hold password hashes. The hives that are collected can hold
  secrets too: if automatic sign-in is set up, its password can be in SOFTWARE.
- The script does not collect `$MFT` or `$J`.
- Compressed and encrypted (EFS) files are not read from the raw volume. The
  manifest says so when one is met.

## Things to know

- **Antivirus.** The program opens the volume (`\\.\C:`) and reads it
  directly. Security products watch for that and may question or block it. The
  script uses `esentutl /vss` and `reg save`, which they may also flag. Neither
  tool tries to hide. When Windows says a file was refused because it is, or
  was, malware (errors 225 and 226), the refusal is recorded and the file is not
  read another way. But a security product can also answer with a plain "access
  denied", which cannot be told from an ordinary one, and the program does read
  the raw volume after an ordinary one. So it can end up reading a file that a
  security product meant to block. Ask whoever runs the product before you use
  the program.
- **The zip is sensitive.** It holds user names, command lines, network
  details, file names, web history and registry hives. Handle it as evidence: keep it
  encrypted, record who has had it, and never commit one to a repository.
- **A live system keeps changing.** The raw read is not a snapshot. A record
  that is caught half-written when a file is looked up is read up to three
  times. If the first record of `$MFT` cannot be used, its copy in `$MFTMirr` is.
  The copy of `$MFT` is left as it was read: half-written records are counted in
  `collection.json`, and records the disk could not give are zeros and counted
  too. Record the SHA-256 of the zip yourself once it is written.
- **Databases that were open.** The browser history files and the User Access
  Logging files are databases, copied as they are on the disk. The newest entries
  can still be in a companion file. Firefox's `places.sqlite-wal` is taken too,
  but it is copied a moment later than the database. So the last few minutes, or
  more, can be missing.
- **Side effects.** Running either tool can add Prefetch and event log entries
  for the tool and the Windows programs it starts, write PowerShell's own cache
  files in your profile, and update last-access times where Windows keeps them.
  The script's `esentutl /vss` step makes shadow copies.
- **Network traffic.** Neither tool uploads anything. Writing to a network share
  is up to you. Turning account numbers (SIDs) into names, and reading group
  members, can query a domain controller. The check at the end never asks about a
  file on a network drive. Listing a cloud folder can make the
  sync program fetch that folder's list of names, but not the contents of the
  files; `-NoCloud` avoids it.
- **The script inside the program.** The program writes the script to a working
  folder inside the output folder and runs it with its own rights. So that nobody
  can swap it first, the program holds it open, with no writing, renaming or
  deleting allowed, checks it is still what was written, and lets go only when
  PowerShell has finished. No special permissions are set on the folder, so
  someone else who can write there could still alter the results: use an output
  folder that only you can write to.
- **The script's shadow copies.** For each locked file, `esentutl /vss` makes a
  temporary shadow copy and removes it again. That writes to the drive, takes a
  few seconds a file, and on a drive that is short of shadow storage Windows may
  drop its oldest existing shadow copy to make room. If the existing shadow
  copies matter to you, use the program: it makes none. A hive and its `.LOG1`
  and `.LOG2` files each come from their own shadow copy, so a log can be newer
  than its hive and may not replay cleanly. The manifest has a note when this
  happened.
- **Another drive.** With `-Drive D` (or `-drive D`) the files come from D:,
  but the live data is always about the running system. The script only uses
  `reg save` on the drive Windows is running from.
- **BitLocker.** On an unlocked drive Windows hands the program decrypted
  data, so it should work. This has not been tested.
- NTFS only. ReFS and FAT drives are not supported by the program.
- The program finds files from the `$MFT` records, not from the folder
  indexes. `-max-evtx-mb` applies to each log on its own.

## What was tested, and what was not

Run for real:

- **The program, version 0.1.0, once as an administrator** by its owner on a
  Windows 11 machine: 1,441 files, 318 MB, in 34 seconds, with no errors and
  nothing under `notCollected`. That run read a real `$MFT` and `$J` and locked
  files from the raw volume. Everything added since (the longer list, `looked`
  and the check of what is still set to run) was not part of it.
- Both tools, version 0.2.0, once **without** administrator rights on one Windows
  11 machine. The program took 20 seconds, 2 of them for the check. The script
  took 3 minutes for 2 million files on the drive, about 17 seconds of it for the
  check. Both listed the same 1,062 entries with the same ranks: 2 to look at
  first, 6 worth a look.

Tested with made-up files:

- The NTFS reader (`go test ./...`) against a small made-up NTFS image: boot
  sector, fixups (good and torn), data runs (sparse, negative offsets), resident
  and non-resident data, attribute lists (resident and non-resident), a
  fragmented `$MFT`, an `$MFT` continued through an attribute list, path
  look-up, and a `$J` with a sparse start. Also a torn first record, the
  `$MFTMirr` copy, records that cannot be read, a disk that stops answering, and
  a reparse point whose flag is missing. Random and damaged input is fed to the
  parsers to check that they never panic.
- The collection logic against made-up folder trees and the made-up image,
  including dates the zip format cannot hold and refusals as malware (the
  Windows error codes, not a real antivirus).
- Holding the script open: it cannot be changed, removed or renamed, and
  PowerShell can still run it. On a local NTFS drive only.
- The script's listing, copying, manifest and zip code (`tests\Test-Collect.ps1`),
  in Windows PowerShell 5.1 and PowerShell 7. That includes a zip that fails part
  way. A junction stands in for a cloud folder, and a made-up function for
  `esentutl`.
- In both tools: browsers, remote access tools, web server logs found through the
  servers' settings, limits by age and size, unusual folders, that secrets beside
  them are left alone, and each switch that takes more.
- That the script's copy of `targets.json`, `persist.json` and the picture, and
  the table above, are the same as their sources, and that the website knows the
  files it is said to read. After a change, `go test -run TestShared -update`
  writes the copies again.
- The check of what is still set to run: the same made-up entries through both
  tools (`testdata\persist-cases.json`), and a made-up quiet machine and a made-up
  bad one through the program. No real service, task, Run key or shortcut was made
  to test it.

Not tested:

- **Nothing added in 0.2.0 has been run as an administrator.** With those rights
  the check sees more (every task, everyone who is signed in, what Defender
  ignores), so its list can be longer than it was here.
- The script as an administrator: `esentutl /vss`, `reg save`, and the SAM and
  SECURITY hives in either tool.
- Whether a security product objects to either tool. The script holds a list of
  words that bad commands use, and one may react to that.
- A real double click on either tool. The picture was seen in a console window in
  both, and the wait for Enter in the program only.
- Real web servers, a real Windows Server and its User Access Logging files, and
  the files of nearly all the remote access tools. Their places come from public
  write-ups.
- The listing of a real cloud folder, and an output folder on a network share.
- Any Windows other than Windows 11: no Windows 10, no Server, no other language.
  The arm64 and 386 builds are only built, not run.
- Drives with 4K sectors, BitLocker, very large `$MFT`s, zips over 4 GB.

Try it on a test machine before you rely on it in an incident.
