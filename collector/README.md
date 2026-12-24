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

Script parameters:

- `-Out <folder>`: where to write. Default: the current folder.
- `-Drive C`: the drive to list and copy from.
- `-NoZip`: leave the collection as a folder.
- `-IncludeSecrets`: also save the SAM and SECURITY hives.
- `-IncludeToolSettings`: also copy tool settings that can hold saved passwords.
  See "Tool settings" below.
- `-LiveOnly`: only the live data. No listing, no file copies.
- `-NoListing`: skip `Live\files.csv`, the slow part.
- `-NoCloud`: leave cloud folders (OneDrive and the like) out of
  `Live\files.csv`.

Program flags:

- `-out <folder>`: where to write. Default: the current folder.
- `-drive C`: the NTFS drive to collect from.
- `-secrets`: also collect the SAM and SECURITY hives.
- `-tool-settings`: also collect tool settings that can hold saved passwords. See
  "Tool settings" below.
- `-live=false`: do not run the script for live data.
- `-max-evtx-mb N`: skip any one event log larger than N MB. 0 means no limit.
- `-version`: print the version.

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

Files, kept at their original paths under `C\`:

- `Windows\Prefetch\*.pf`
- `$Recycle.Bin\<SID>\$I*`: the small records of what was deleted, and when
- `Windows\System32\winevt\Logs\*.evtx`
- `Windows\System32\Tasks\**`
- `Windows\System32\sru\SRUDB.dat`
- `Windows\AppCompat\Programs\Amcache.hve`
- `Windows\System32\config\SYSTEM` and `SOFTWARE`
- each user's `NTUSER.DAT` and `UsrClass.dat`
- each user's `Recent\**` (shortcuts and jump lists) and PowerShell history
  (`ConsoleHost_history.txt`)
- with each registry hive, its `.LOG1` and `.LOG2` files when they can be read

And these where they exist. Most machines have only a few of them, and one that
is not there is not reported:

- browser history: `History` from each Chrome and Edge profile, and
  `places.sqlite` from each Firefox profile. No cookies, saved passwords or cache
- User Access Logging: `Windows\System32\LogFiles\Sum\*.mdb` (Windows Server only)
- AnyDesk: `ad_svc.trace` and `connection_trace.txt` from `ProgramData\AnyDesk`,
  `ad.trace` and `connection_trace.txt` from each user
- TeamViewer: `Connections_incoming.txt` from `Program Files` and
  `Program Files (x86)`, `Connections.txt` from each user
- `Windows\INF\setupapi.dev.log` and the older `setupapi.dev.*.log`
- `Windows\System32\drivers\etc\hosts`
- SSH: each user's `.ssh\known_hosts` and `.ssh\authorized_keys`, and
  `ProgramData\ssh\administrators_authorized_keys`. Nothing else in those
  folders, so never a private key file

### Tool settings

Only with `-IncludeToolSettings` (script) or `-tool-settings` (program):

- `rclone.conf` from each user's `AppData\Roaming\rclone` and `.config\rclone`
- `WinSCP.ini` from each user's `AppData\Roaming`
- FileZilla's `sitemanager.xml` and `recentservers.xml` from each user
- `*.rdp` directly in each user's Documents and Desktop folders, hidden ones too

They show where files could have been sent and which machines were reached. They
are off by default because they can hold saved passwords or tokens that still
work, for systems you may have no authority over. Take them when you need them
and are allowed to have them.

When you do not ask for them, the tools still look for them. Each one that is
there is named on the screen and under `notCollected` in `collection.json`: its
path only, and it is not opened. Without administrator rights other users'
folders cannot be looked in; those are listed under `errors`. Documents and
Desktop folders that were moved, to OneDrive for example, are not looked in.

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
files that were seen and left out on purpose.
How a file was read is one of `copy`, `raw-ntfs`, `esentutl-vss`, `reg-save`
or `generated`. A hive saved with `reg save` is a clean rewrite by the
registry, not the bytes on disk, and has no log files with it.

File times inside the zip are UTC. The zip format cannot hold a date before
1980 or after 2107, so there such a file has the time of the run instead.
`collection.json` has the real one.

## What is not collected

- No documents as files: nothing from Documents, Desktop or Downloads (except
  `*.rdp` files when you ask for tool settings) and no mail.
- From browsers, only the history file. No cookies, saved passwords or cache.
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
  can still be in a companion file, such as Firefox's `places.sqlite-wal`, which
  is not collected. So the last few minutes, or more, can be missing.
- **Side effects.** Running either tool can add Prefetch and event log entries
  for the tool and the Windows programs it starts, write PowerShell's own cache
  files in your profile, and update last-access times where Windows keeps them.
  The script's `esentutl /vss` step makes shadow copies.
- **Network traffic.** Neither tool uploads anything. Writing to a network share
  is up to you. Turning account numbers (SIDs) into names, and reading group
  members, can query a domain controller. Listing a cloud folder can make the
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

Tested:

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
- The script's listing, copying, manifest and zip code against a made-up tree
  (`tests\Test-Collect.ps1`), in Windows PowerShell 5.1 and PowerShell 7. That
  includes a zip that fails part way. A junction stands in for a cloud folder,
  and a made-up function for `esentutl`.
- In both tools, with made-up files: the browser, User Access Logging, remote tool,
  device log and SSH paths, that cookies, saved passwords and private keys beside
  them are left alone, and tool settings with and without the switch. The
  collected paths are checked against a copy of the site's own patterns.
- One run of each tool **without** administrator rights on one Windows 11
  machine: the script with `-LiveOnly` (in both PowerShells), the program with
  `-live=false`. That was before the browser, User Access Logging, remote tool,
  device log, SSH and tool settings files were added.
- The program builds for amd64, arm64 and 386.

Not tested:

- **No elevated run has been made.** Reading a real volume, a real `$MFT` and
  `$J`, the raw read of locked files, `esentutl /vss`, `reg save` and the SAM
  and SECURITY hives have not been run on a real system.
- The whole script (listing and file copies) against a real drive, or the
  listing of a real cloud folder.
- The program running the built-in script for real (`-live=true`) since the script
  has been held open, and an output folder on a network share.
- User Access Logging files from a real Windows Server, and real AnyDesk,
  TeamViewer, rclone, WinSCP or FileZilla files.
- Browser history while a real browser has it open.
- Any Windows other than that one Windows 11 machine: no Windows 10, no
  Server, no other language. The arm64 and 386 builds have not been run.
- Drives with 4K sectors, BitLocker, very large `$MFT`s, zips over 4 GB.

Try it on a test machine before you rely on it in an incident.
