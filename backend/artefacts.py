"""Investigate: files whose name and place say something about what happened.

A listing gives names, sizes and times, never contents. So each rule here is a
file an investigator would want to know is there, with what its times mean and
what it cannot show. Rules are grouped under six questions.

A rule matches on the lower-cased name and folder:

* ``names``: the whole name is one of these, or
* ``starts`` and ``ends``: it starts with one and ends with one (either may be
  left out). A rule with none of the three takes every file in its folders.
* ``where``: folders it must be in. ``under/a/b`` is that folder at any depth
  and everything below it, ``in/a/b`` is files directly in it, ``*`` stands for
  any run of characters in one folder name and ``in/`` is the top of the drive.
* ``outside``: folders, written the same way, that it must not be in.
* ``skip``: names it does not mean. In one with ``?``, each ``?`` is one letter or digit, and only a file of a
  kilobyte or less is meant: a name alone is easy to copy.

A copy of a Windows drive kept inside a user's folder (a collection, a backup, a
lab) has every one of these files too. They say nothing about this machine, so a
rule with ``where`` passes them by and the ``copy`` check reports the copy once.

``calm`` (see ``CALM``) is the reason a finding looks ordinary. It is still a
finding: the page folds it away with the reason beside it.

``tools/build_static.py`` puts ``table()`` in ``docs/patterns.js`` and ``spot``
in ``docs/worker.js`` mirrors ``Spotter``, so change both.
"""
from __future__ import annotations

import calendar
import re
from collections import defaultdict

# The most findings kept for one rule. The newest are kept.
CAP = 200
# How many of the other files in one finding are named with it.
NAMES = 60

QUESTIONS = [
    ("ran", "Tools that ran", "Was anything run or left here that should not have been?"),
    ("left", "Left the network", "Could data have been taken off this machine?"),
    ("remote", "Remote access", "Did someone reach this machine, or leave it, by remote control?"),
    ("persist", "Persistence", "Was anything set up to start again by itself?"),
    ("devices", "Devices and drives", "Were other drives or shares used?"),
    ("creds", "Passwords and keys", "Which passwords, sessions and keys were within reach?"),
    ("traces", "Logs and traces", "What records are left, and was anything cleared?"),
]

_PREFETCH = ("under/windows/prefetch",)
_RUN_TIMES = ("First run", "Last run")
_PROGRAMS = (".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr", ".com")
_LOGS = ("under/windows/system32/winevt/logs",)
_NOT_RUN = "That it ran, or that the file is what its name says. A renamed tool is not found this way."
_PREFETCH_CANNOT = ("What the program did or who ran it. Windows keeps about 1,024 Prefetch files and drops "
                    "the oldest, and servers usually keep none.")
_PECMD = "Parse the Prefetch folder with PECmd for the run count and the last eight run times."
_HASH = "Collect the file and check its hash. Look for a Prefetch file and an Amcache entry with the same name."
_EVTX = "Collect the log and read it with EvtxECmd or Event Viewer."
_CHROMIUM = ("under/google/chrome/user data", "under/microsoft/edge/user data",
             "under/bravesoftware/brave-browser/user data")
_FIREFOX = ("under/mozilla/firefox", "under/.mozilla/firefox")
_OPENED = ("Created", "Last changed")
_PAGES = (".aspx", ".ashx", ".asmx", ".asp", ".php", ".jsp", ".jspx", ".cfm")
_NOT_TAKEN = ("That it was read or copied. Last opened is only the latest time, Windows often does not keep it "
              "up to date, and the browser itself opens the file all day.")


def _rule(id: str, question: str, title: str, shows: str, cannot: str, next: str, *, names=(), starts=(), ends=(),
          where=(), outside=(), skip=(), min_size=0, check="", weight=1, clock="modified", many=False,
          times=("Created", "Last changed"), system="windows", expect=False, needs_folder=False, pack=0) -> dict:
    return {"id": id, "question": question, "title": title, "shows": shows, "cannot": cannot, "next": next,
            "names": list(names), "starts": list(starts), "ends": list(ends), "where": list(where),
            "outside": list(outside), "skip": list(skip), "min_size": min_size, "check": check, "weight": weight,
            "clock": clock, "many": many, "times": list(times), "system": system, "expect": expect,
            # A record that gives a name and no folder says nothing for this rule.
            "needs_folder": needs_folder,
            # This many findings under one folder are one finding: something was unpacked there.
            "pack": pack}


def _ran(*programs: str) -> list[str]:
    """Prefetch names start with the program's name and a dash."""
    return [p + "-" for p in programs]


RULES = [
    # ------------------------------------------------------------ tools that ran
    _rule("tool-attack", "ran", "Attack or password-theft tool, by name",
          "A file with the name of a known tool is, or was, on this drive. Created is usually when it arrived.",
          _NOT_RUN, _HASH, weight=3, clock="created",
          names=("mimikatz.exe", "mimilib.dll", "mimidrv.sys", "rubeus.exe", "sharphound.exe", "sharphound.ps1",
                 "lazagne.exe", "nanodump.exe", "pypykatz.exe", "procdump.exe", "procdump64.exe", "adfind.exe",
                 "powerview.ps1", "invoke-mimikatz.ps1", "seatbelt.exe", "winpeas.exe", "winpeasx64.exe",
                 "kerbrute.exe", "secretsdump.exe", "nc.exe", "ncat.exe", "bloodhound.exe", "azurehound.exe",
                 "safetykatz.exe", "bettersafetykatz.exe", "sharpkatz.exe", "sharpdump.exe", "sharpchrome.exe",
                 "sharpdpapi.exe", "snaffler.exe", "certify.exe", "inveigh.exe", "netexec.exe", "nxc.exe",
                 "crackmapexec.exe", "veeam-get-creds.ps1", "veeamhax.exe", "webbrowserpassview.exe", "chromepass.exe",
                 "netpass.exe", "mailpv.exe", "rdpv.exe", "vncpassview.exe", "wirelesskeyview.exe", "passwordfox.exe",
                 "ladon.exe", "gt_net.exe",
                 "adrecon.ps1", "powersploit.psm1")),
    _rule("tool-blind", "traces", "Tool for switching off security software, by name",
          "A tool made to stop, blind or remove virus protection is, or was, on this drive. Ransomware crews run "
          "one of these just before the attack itself.",
          _NOT_RUN + " A few are sold as clean-up tools and used by enthusiasts.", _HASH, weight=3, clock="created",
          names=("dcontrol.exe", "defendercontrol.exe", "defender control.exe", "powertool64.exe", "powertool.exe",
                 "pchunter64.exe", "pchunter32.exe", "gmer.exe", "hrsword.exe", "tdsskiller.exe", "powerrun.exe",
                 "powerrun_x64.exe", "nsudo.exe", "nsudolg.exe", "backstab.exe", "edrsandblast.exe", "ydark.exe",
                 "kdu.exe", "aukill.exe", "terminator.exe")),
    _rule("driver-abuse", "traces", "Driver that attackers bring with them, by name",
          "A signed driver with a known weakness. Attackers load one to switch off security software from inside "
          "Windows. Many also belong to overclocking and hardware tools.",
          "That it was loaded, or by whom. The name alone does not say which version it is.",
          "Look for a service of the same name in System event 7045, and check the file's hash on loldrivers.io.",
          weight=2, clock="created",
          names=("rtcore64.sys", "rtcore32.sys", "gdrv.sys", "zam64.sys", "zamguard64.sys", "truesight.sys",
                 "rwdrv.sys", "hlpdrv.sys", "throttlestop.sys", "throttleblood.sys", "rentdrv2.sys", "nseckrnl.sys",
                 "dbutil_2_3.sys", "aswarpot.sys", "mhyprot2.sys", "mhyprot3.sys", "kprocesshacker.sys",
                 "wsftprm.sys", "viragt64.sys", "iqvw64e.sys", "winring0x64.sys", "capcom.sys", "gamedriverx64.sys",
                 "stpm_old.sys", "stpm_new.sys", "googleapiutil64.sys")),
    _rule("tool-scan", "ran", "Network scanning tool, by name",
          "A scanner used to find other machines and open shares is, or was, on this drive.",
          _NOT_RUN + " IT staff use these tools too.", _HASH, weight=3, clock="created",
          names=("advanced_ip_scanner.exe", "advanced_port_scanner.exe", "netscan.exe", "netscan64.exe", "nmap.exe",
                 "masscan.exe", "ipscan.exe", "rustscan.exe", "nbtscan.exe", "sharpshares.exe", "adexplorer.exe",
                 "adexplorer64.exe", "pingcastle.exe"),
          starts=("advanced_ip_scanner_", "advanced_port_scanner_"), ends=(".exe",)),
    _rule("tool-psexec", "ran", "PsExec or a tool like it",
          "PSEXESVC.exe in the Windows folder means PsExec was used against this machine from another one. "
          "PsExec.exe means it was on hand to be run from here.",
          "Which machine it came from or what it ran. IT staff use PsExec too.",
          "Read System event 7045 for the PSEXESVC service and Security event 4624 around the same time.",
          weight=3, clock="created", names=("psexec.exe", "psexec64.exe", "psexesvc.exe", "paexec.exe", "remcomsvc.exe")),
    _rule("pf-attack", "ran", "A known attack tool ran (Prefetch)",
          "Windows wrote a Prefetch file for a program with a known tool's name, so it ran on this machine.",
          _PREFETCH_CANNOT, _PECMD, weight=3, clock="created", times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("mimikatz.exe", "rubeus.exe", "sharphound.exe", "lazagne.exe", "procdump.exe", "procdump64.exe",
                      "nanodump.exe", "adfind.exe", "psexec.exe", "psexec64.exe", "psexesvc.exe", "paexec.exe",
                      "advanced_ip_scanner.exe", "advanced_port_scanner.exe", "netscan.exe", "nmap.exe",
                      "masscan.exe", "ipscan.exe", "seatbelt.exe", "winpeas.exe", "kerbrute.exe", "netscan64.exe",
                      "rustscan.exe", "nbtscan.exe", "snaffler.exe", "sharpshares.exe", "azurehound.exe", "nxc.exe",
                      "netexec.exe", "crackmapexec.exe", "dcontrol.exe", "pchunter64.exe", "powertool64.exe",
                      "gmer.exe", "tdsskiller.exe", "backstab.exe", "edrsandblast.exe")),
    _rule("pf-recon", "ran", "Commands used to look around ran (Prefetch)",
          "Built-in commands that show who is signed in, the domain and the machine ran here. "
          "Several first run within minutes of each other is a common early step of an intrusion.",
          _PREFETCH_CANNOT + " Administrators run these too.", _PECMD, weight=2, clock="created", times=_RUN_TIMES,
          where=_PREFETCH, ends=(".pf",),
          starts=_ran("whoami.exe", "nltest.exe", "systeminfo.exe", "quser.exe", "qwinsta.exe", "dsquery.exe",
                      "csvde.exe", "ldifde.exe")),
    _rule("pf-paste", "ran", "Programs that copy-and-paste attacks start (Prefetch)",
          "In a ClickFix or CrashFix attack the user is talked into pasting a command, which starts one of these: "
          "mshta, finger (sometimes copied to ct.exe), wscript, cscript, pythonw, certutil, bitsadmin or regsvr32. "
          "A first run close to the other findings is worth following up.",
          _PREFETCH_CANNOT + " Some of these also run in ordinary use.",
          _PECMD + " The pasted command itself is in RunMRU in the user's NTUSER.DAT.", weight=2, clock="created",
          times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("mshta.exe", "finger.exe", "ct.exe", "wscript.exe", "cscript.exe", "pythonw.exe",
                      "certutil.exe", "bitsadmin.exe", "regsvr32.exe")),
    _rule("pf-shell", "ran", "Command shells ran (Prefetch)",
          "PowerShell and the command prompt ran. Last run shows the latest use of each.",
          _PREFETCH_CANNOT + " Windows runs these itself, so only the times help.", _PECMD, times=_RUN_TIMES,
          where=_PREFETCH, ends=(".pf",), starts=_ran("powershell.exe", "pwsh.exe", "cmd.exe")),
    _rule("finger-copy", "ran", "ct.exe, a renamed copy of finger.exe",
          "CrashFix copies the Windows finger program to ct.exe in the user's temporary folder and uses it "
          "to fetch the next command.",
          "That this ct.exe is that copy: check its hash against finger.exe.", _HASH, weight=3, clock="created",
          names=("ct.exe",), where=("under/users/*/appdata",)),
    _rule("temp-scripts", "ran", "Script in a user's temporary folder",
          "A script written straight into the temporary folder. Pasted commands often save their next stage here.",
          "That it ran or is harmful. Installers write scripts here too.",
          "Collect it and read it.", weight=2, clock="created", skip=("__psscriptpolicytest_????????.???.ps1", "__psscriptpolicytest_????????.???.psm1"),
          ends=(".ps1", ".hta", ".vbs", ".js", ".bat", ".cmd"), where=("in/users/*/appdata/local/temp",)),
    _rule("portable-python", "ran", "Python kept inside a user's profile",
          "A copy of Python in a user's own folders, not an installed one. CrashFix unpacks a portable Python "
          "to run its remote access tool with pythonw.exe.",
          "That it is harmful: developers and some programs do the same.",
          "Look at what sits beside it, and check Prefetch for PYTHONW.EXE.", weight=2, clock="created",
          names=("pythonw.exe",), where=("under/users/*/appdata", "under/users/*/downloads", "under/users/public"),
          outside=("under/appdata/local/programs/python", "under/microsoft/windowsapps")),
    _rule("prefetch", "ran", "Prefetch files",
          "One file for each program that ran. Created is about the first run and last changed the latest, "
          "so the newest ones show what ran most recently.",
          _PREFETCH_CANNOT, _PECMD, many=True, times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",)),
    _rule("amcache", "ran", "Amcache (programs seen on this machine)",
          "A record of programs that were present or ran, with each one's path, first-seen time and SHA-1 hash.",
          "That a program ran: some entries are only programs Windows noticed. Its own time changes often.",
          "Parse Amcache.hve with AmcacheParser and look up the hashes.", expect=True,
          names=("amcache.hve",), where=("in/windows/appcompat/programs",)),
    _rule("ps-history", "ran", "PowerShell command history",
          "The commands this user typed into PowerShell, oldest first. Last changed is the last command.",
          "When each earlier command ran, or anything run from a script.",
          "Collect the file and read it. Look for downloads, encoded commands and tools started from odd folders.",
          weight=2, names=("consolehost_history.txt",)),
    _rule("ps-logs", "ran", "PowerShell logs",
          "Script text and commands, where logging was on (events 4103 and 4104).",
          "Anything if script block logging was off, which is the default.", _EVTX, many=True, where=_LOGS,
          names=("microsoft-windows-powershell%4operational.evtx", "windows powershell.evtx")),
    _rule("user-hives", "ran", "User registry files",
          "Each user's recently opened files, programs started from the desktop, typed paths and opened folders.",
          "Anything without parsing. Last changed is only the last time Windows wrote to the file.",
          "Collect NTUSER.DAT and UsrClass.dat with their .LOG files and parse with RECmd or Registry Explorer.",
          many=True, names=("ntuser.dat", "usrclass.dat"), where=("under/users", "under/documents and settings")),
    _rule("system-hives", "ran", "System registry files",
          "Services, installed programs, USB devices, network history and the program compatibility cache.",
          "Anything without parsing. Last changed is only the last time Windows wrote to the file.",
          "Collect SYSTEM, SOFTWARE, SAM and SECURITY with their .LOG files and parse with RECmd.",
          many=True, expect=True, names=("system", "software", "sam", "security"), where=("in/windows/system32/config",)),
    _rule("activity", "ran", "Windows activity history",
          "Programs used and files opened by this user over about the last 30 days.",
          "Anything on machines where activity history was switched off.",
          "Parse ActivitiesCache.db with WxTCmd.", names=("activitiescache.db",)),
    _rule("pca", "ran", "Program launch list (Windows 11)",
          "Programs started from the desktop, each with its last run time.",
          "Programs started by services or other programs.", "Collect the file. It is plain text.",
          names=("pcaapplaunchdic.txt", "pcageneraldb0.txt"), where=("in/windows/appcompat/pca",)),
    _rule("sysmon", "ran", "Sysmon log",
          "Sysmon is installed, so every program start, network connection and file creation may be logged.",
          "Anything from before the log's first record.", _EVTX, where=_LOGS,
          names=("microsoft-windows-sysmon%4operational.evtx",)),
    _rule("odd-program", "ran", "Program in a folder programs do not normally run from",
          "A program or script sits in a shared, temporary or data folder. Intruders use these folders "
          "because any account can write to them.",
          "That it is harmful. Installers and updaters leave files in some of these folders too.",
          "Collect the file and check its hash. Compare its created time with the other findings.",
          weight=2, clock="created", ends=_PROGRAMS,
          where=("under/users/public", "under/perflogs", "in/programdata", "in/windows/temp", "in/windows/tasks",
                 "in/users/*/appdata/roaming", "under/windows/system32/spool/drivers/color")),
    _rule("lookalike", "ran", "Program named to look like part of Windows",
          "The name is a near miss of a real Windows program, such as svhost.exe for svchost.exe.",
          "That it ran.", _HASH, weight=3, clock="created",
          names=("svhost.exe", "scvhost.exe", "svch0st.exe", "svchosts.exe", "lsasss.exe", "lsas.exe", "lssas.exe",
                 "csrs.exe", "cssrs.exe", "exp1orer.exe", "explore.exe", "winlogin.exe", "rundl32.exe",
                 "rund1l32.exe", "services32.exe", "taskhosts.exe")),
    _rule("misplaced", "ran", "Windows system program outside the Windows folder",
          "A file with the name of a core Windows program is somewhere other than the Windows folder. "
          "The real ones only run from there.",
          "That it is harmful: a copy kept for a legitimate reason looks the same.", _HASH, weight=3, clock="created",
          names=("svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "winlogon.exe", "services.exe", "spoolsv.exe",
                 "taskhostw.exe", "wininit.exe", "dllhost.exe", "conhost.exe", "rundll32.exe"),
          outside=("under/windows", "under/*windows*", "under/winnt"), needs_folder=True),
    _rule("ntds-copy", "ran", "Copy of the Active Directory database",
          "ntds.dit holds every account and password hash in the domain. A copy outside its own folder "
          "is how those hashes are stolen.",
          "Whether it left the network.", "Treat every domain password as exposed until this is explained.",
          weight=3, clock="created", names=("ntds.dit",), outside=("under/windows/ntds",)),
    _rule("lsass-dump", "ran", "Memory dump of the sign-in process",
          "A dump of lsass holds the passwords and tickets of everyone signed in at the time.",
          "Who made it. Windows writes one itself when the process crashes.",
          "Treat the accounts signed in at that time as exposed. Check Defender and Sysmon logs for what made it.",
          weight=3, clock="created", starts=("lsass",), ends=(".dmp",)),
    _rule("hive-copy", "ran", "Saved copy of the password registry files",
          "SAM, SYSTEM and SECURITY saved under another name. Together they give up the local password hashes.",
          "Whether they left the machine.", "Treat local account passwords as exposed.", weight=3, clock="created",
          names=("sam.save", "system.save", "security.save", "sam.hiv", "system.hiv", "security.hiv",
                 "sam.hive", "system.hive", "security.hive", "sam.bak", "system.bak", "security.bak")),
    _rule("drive-copy", "ran", "A copy of a Windows drive, or part of one, is kept in a folder here",
          "The registry files, event logs or Prefetch files of a Windows machine are inside a user's or a program's "
          "folder. A backup, a virtual machine or an investigator's collection does this. So does an intruder "
          "who gathers the password files to take away.",
          "Which machine the copy is of, or who made it. Trawl leaves these files out of the other findings, "
          "because they say nothing about this machine.",
          "Ask who made the copy and why. If nobody can say, treat the passwords in its SAM, SYSTEM and SECURITY "
          "files as exposed.", weight=2, clock="created", many=True, check="copy",
          names=("system", "software", "sam", "security", "ntuser.dat", "srudb.dat", "amcache.hve"),
          ends=(".pf", ".evtx"),
          where=("in/windows/system32/config", "in/users/*", "in/windows/system32/sru", "in/windows/prefetch",
                 "in/windows/system32/winevt/logs", "in/windows/appcompat/programs")),

    # ---------------------------------------------------------- left the network
    _rule("rclone", "left", "rclone, a cloud copying tool",
          "rclone.conf is written when a cloud destination is set up, and names it. "
          "Created is about when that was done.",
          "What was copied or how much.",
          "Collect rclone.conf: it names the cloud service and account, and may hold access tokens the provider "
          "can trace. Use SRUM for how much rclone sent.",
          weight=3, clock="created", names=("rclone.conf", ".rclone.conf", "rclone.exe"), system=""),
    _rule("pf-transfer", "left", "A file transfer tool ran (Prefetch)",
          "A program made for copying files to another service or server ran on this machine.",
          _PREFETCH_CANNOT, _PECMD + " Then use SRUM for how much it sent.", weight=3, clock="created",
          times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("rclone.exe", "megasync.exe", "megacmdserver.exe", "megaclient.exe", "winscp.exe",
                      "filezilla.exe", "pscp.exe", "psftp.exe", "restic.exe", "freefilesync.exe", "azcopy.exe",
                      "s5cmd.exe", "s3browser-win32.exe", "goodsync.exe", "cyberduck.exe", "megatools.exe",
                      "storageexplorer.exe")),
    _rule("pf-archive", "left", "An archive tool ran (Prefetch)",
          "Packing many files into one archive is a common step before copying them out. "
          "7zG.exe is the right-click menu and 7z.exe the command line.",
          _PREFETCH_CANNOT + " People use these tools every day.", _PECMD, weight=2, clock="created",
          times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("7z.exe", "7zg.exe", "7za.exe", "winrar.exe", "rar.exe", "makecab.exe")),
    _rule("tool-transfer", "left", "File transfer program, by name",
          "A program made for copying files to a cloud service or another server is on this drive.",
          _NOT_RUN + " These are everyday tools in many offices.", _HASH, weight=2, clock="created",
          names=("megasync.exe", "megacmdserver.exe", "megaclient.exe", "winscp.exe", "filezilla.exe", "pscp.exe",
                 "psftp.exe", "restic.exe", "freefilesync.exe", "azcopy.exe", "s5cmd.exe", "s3browser-win32.exe",
                 "s3browser-con.exe", "goodsync.exe", "cyberduck.exe", "megatools.exe")),
    _rule("transfer-config", "left", "Saved settings of a file transfer program",
          "Which servers the program was pointed at. FileZilla's recentservers.xml and WinSCP.ini name them.",
          "What was sent.", "Collect the file and read the server names.", weight=2,
          names=("winscp.ini", "recentservers.xml", "sitemanager.xml", "megasync.cfg")),
    _rule("staged-archive", "left", "Large archive in a staging folder",
          "An archive of 100 MB or more in a shared or temporary folder. Data is often packed in a place like "
          "this before it is copied out. Created is when packing began and last changed when it ended.",
          "What is inside, or whether it left the machine.",
          "Collect it if it is still there. If the record is deleted, its size is still a measure of what was packed.",
          weight=2, clock="created", min_size=100_000_000, ends=(".7z", ".zip", ".rar", ".tar", ".gz", ".tgz"),
          where=("under/users/public", "under/perflogs", "in/programdata", "under/windows/temp", "in/",
                 "in/users/*/appdata/local/temp", "under/$recycle.bin"), times=("Packing began", "Packing ended")),
    _rule("srum", "left", "SRUM database (network use by program)",
          "Bytes sent and received by each program, hour by hour, for about the last 30 to 60 days. "
          "It is the best record of how much data a tool sent.",
          "Where the data went.", "Parse SRUDB.dat with SrumECmd, with the SOFTWARE registry file beside it.",
          expect=True, names=("srudb.dat",), where=("in/windows/system32/sru",)),
    _rule("browser-chromium", "left", "Chrome, Edge or Brave history",
          "Sites visited and files downloaded, with times. Look for file sharing and web mail sites, "
          "and for tools being downloaded.",
          "Private windows, or history the user cleared.", "Collect the History file and read it with a browser history tool.",
          names=("history",), where=("under/google/chrome/user data", "under/microsoft/edge/user data",
                                     "under/bravesoftware/brave-browser/user data")),
    _rule("browser-firefox", "left", "Firefox history",
          "Sites visited and files downloaded, with times.", "Private windows, or history the user cleared.",
          "Collect places.sqlite and read it with a browser history tool.", names=("places.sqlite",), system=""),
    _rule("bits", "left", "Background transfer (BITS) records",
          "Downloads and uploads handed to Windows to carry out in the background, a way to move files quietly.",
          "Jobs older than the records kept.", "Parse qmgr.db with BitsParser and read the Bits-Client log.",
          many=True, names=("qmgr.db", "qmgr0.dat", "qmgr1.dat", "microsoft-windows-bits-client%4operational.evtx"),
          where=("in/programdata/microsoft/network/downloader",) + _LOGS),
    _rule("firewall-log", "left", "Windows Firewall log",
          "Connections allowed or dropped, with addresses and ports, where logging was switched on.",
          "Anything if logging was off, which is the default. The file is then empty or missing.",
          "Collect it. A size of 0 KB means logging was off.", names=("pfirewall.log", "pfirewall.log.old")),

    # ------------------------------------------------------------- remote access
    _rule("anydesk", "remote", "AnyDesk",
          "ad_svc.trace and connection_trace.txt record sessions coming in, with times and the other side's "
          "AnyDesk number. ad.trace records sessions started from here.",
          "What was done in a session.", "Collect all three files. connection_trace.txt is a plain list of sessions.",
          weight=3, names=("ad.trace", "ad_svc.trace", "connection_trace.txt", "anydesk.exe")),
    _rule("teamviewer", "remote", "TeamViewer",
          "Connections_incoming.txt lists every session into this machine, with start and end times "
          "and the other side's TeamViewer number.",
          "What was done in a session. Many firms use TeamViewer for support.",
          "Collect Connections_incoming.txt and the TeamViewer log files.", weight=2,
          names=("connections_incoming.txt", "teamviewer.exe", "teamviewer_service.exe"),
          starts=("teamviewer",), ends=("_logfile.log", "_logfile_old.log")),
    _rule("screenconnect", "remote", "ScreenConnect (ConnectWise Control)",
          "The ScreenConnect client is installed, so a remote operator could control this machine.",
          "Who connected or when. Many support firms use it.",
          "Read the Application event log for ScreenConnect entries, and find out who installed it.", weight=2,
          clock="created", names=("screenconnect.clientservice.exe", "screenconnect.windowsclient.exe")),
    _rule("screenconnect-commands", "remote", "Commands run through ScreenConnect",
          "ScreenConnect writes each command an operator runs to a small script file here first. Created is when "
          "the command was run.",
          "What the command was, unless the file is collected: they are often removed afterwards. A support firm's "
          "own commands land here too.",
          "Collect the files and read them. Match their times against the other findings.", weight=2,
          clock="created", ends=(".ps1", ".cmd", ".bat"),
          where=("under/systemtemp/screenconnect", "under/windows/temp/screenconnect")),
    _rule("remote-tools", "remote", "Other remote control or tunnelling tool, by name",
          "A program for controlling this machine from elsewhere, or for tunnelling into the network, is on this drive.",
          _NOT_RUN + " Some are used for ordinary IT support.", _HASH, weight=2, clock="created",
          names=("rustdesk.exe", "ateraagent.exe", "ngrok.exe", "ngrok.yml", "chisel.exe", "plink.exe", "frpc.exe",
                 "frps.exe", "supremo.exe", "supremoservice.exe", "aa_v3.exe", "tvnserver.exe", "winvnc.exe",
                 "vncserver.exe", "rutserv.exe", "rfusclient.exe", "meshagent.exe", "client32.exe", "srservice.exe",
                 "strwinclt.exe", "action1_agent.exe", "action1_remote.exe", "simplehelpcustomer.exe",
                 "simpleservice.exe", "logmein.exe", "lmiguardiansvc.exe", "level-windows-amd64.exe",
                 "ultraviewer_desktop.exe", "ultraviewer_service.exe", "hoptodesk.exe", "dwagent.exe", "dwagsvc.exe",
                 "zohomeeting.exe", "zohours.exe", "tacticalrmm.exe", "fleetdeck_agent_svc.exe", "syncro.service.exe",
                 "syncrolive.agent.exe", "pcmonitorsrv.exe", "ninjarmmagent.exe", "basupsrvc.exe", "cagservice.exe",
                 "pdq-connect-agent.exe", "remoting_host.exe", "parsecd.exe", "rserver3.exe", "romserver.exe",
                 "nezha-agent.exe", "cloudflared.exe", "cloudflared-windows-amd64.exe", "tailscaled.exe",
                 "zerotier-one_x64.exe", "ligolo-agent.exe", "wstunnel.exe", "revsocks.exe", "loclx.exe", "gost.exe",
                 "netbird.exe", "bomgar-scc.exe", "agentmon.exe", "ehorus_agent.exe", "remotepcservice.exe",
                 "g2svc.exe", "g2comm.exe", "todesk.exe", "awesun.exe", "aeroadmin.exe", "dwrcs.exe",
                 "gotoresolveunattended.exe", "code-tunnel.exe")),
    _rule("pf-remote", "remote", "A remote control tool ran (Prefetch)",
          "A remote control or tunnelling program ran on this machine.",
          _PREFETCH_CANNOT, _PECMD, weight=3, clock="created", times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("anydesk.exe", "teamviewer.exe", "teamviewer_service.exe", "rustdesk.exe", "ateraagent.exe",
                      "ngrok.exe", "chisel.exe", "plink.exe", "rutserv.exe", "meshagent.exe", "client32.exe",
                      "supremo.exe", "aa_v3.exe", "tvnserver.exe", "winvnc.exe", "srservice.exe", "action1_agent.exe",
                      "simplehelpcustomer.exe", "logmein.exe", "ultraviewer_desktop.exe", "hoptodesk.exe",
                      "dwagent.exe", "zohomeeting.exe", "tacticalrmm.exe", "ninjarmmagent.exe", "rserver3.exe",
                      "cloudflared.exe", "ligolo-agent.exe", "wstunnel.exe") + ["screenconnect.", "cloudflared-"]),
    _rule("pf-quick-assist", "remote", "Quick Assist ran (Prefetch)",
          "Quick Assist lets someone else see or control this machine, and is part of Windows. Since 2024 callers "
          "pretending to be the help desk have talked people into opening it.",
          _PREFETCH_CANNOT + " It does not show who was at the other end.",
          _PECMD + " Ask the user who they were speaking to at that time.", weight=2, clock="created",
          times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",), starts=_ran("quickassist.exe")),
    _rule("pf-rdp-out", "remote", "Remote Desktop was started from here (Prefetch)",
          "The Remote Desktop client ran, so someone at this machine connected out to another one.",
          _PREFETCH_CANNOT + " It does not show which machine.", _PECMD, clock="created", times=_RUN_TIMES,
          where=_PREFETCH, ends=(".pf",), starts=_ran("mstsc.exe")),
    _rule("rdp-cache", "remote", "Remote Desktop screen cache",
          "This user connected out to another machine by Remote Desktop. Last changed is about the last session. "
          "Pieces of the remote screen can be rebuilt from these files.",
          "Which machine.", "Rebuild the pictures with bmc-tools.", weight=2, many=True,
          ends=(".bmc", ".bin"), where=("under/microsoft/terminal server client/cache",)),
    _rule("rdp-logs", "remote", "Remote Desktop session logs",
          "Sessions coming in, with user and source address (LocalSessionManager 21, 24 and 25), "
          "and sessions going out (RDPClient 1024 and 1102).",
          "Anything older than each log's first record.", _EVTX, many=True, where=_LOGS,
          names=("microsoft-windows-terminalservices-localsessionmanager%4operational.evtx",
                 "microsoft-windows-terminalservices-remoteconnectionmanager%4operational.evtx",
                 "microsoft-windows-terminalservices-rdpclient%4operational.evtx",
                 "microsoft-windows-remotedesktopservices-rdpcorets%4operational.evtx")),
    _rule("ssh-win", "remote", "OpenSSH server set up on Windows",
          "This machine can accept SSH sign-ins. administrators_authorized_keys lists keys that sign in as an administrator.",
          "Who signed in.", "Collect both files and read the OpenSSH event log.", weight=2,
          names=("sshd_config", "administrators_authorized_keys"), where=("in/programdata/ssh",)),
    _rule("ual", "remote", "User Access Logging (servers)",
          "On Windows Server, which accounts and addresses used this server's services, by day, for up to three years.",
          "What they did.", "Parse the folder with SumECmd.", many=True, ends=(".mdb",),
          where=("in/windows/system32/logfiles/sum",)),
    _rule("iis-logs", "remote", "Web server logs",
          "Each request to a web site hosted here, with the caller's address.",
          "Requests from before the oldest log kept.", "Collect the logs for the days around the other findings.",
          many=True, starts=("u_ex", "u_in", "u_nc"), ends=(".log",), where=("under/inetpub/logs",)),
    _rule("web-logs-win", "remote", "Other web server logs on Windows",
          "Logs of Apache, nginx or Tomcat, or the list of requests Windows itself turned away (HTTPERR). Each line "
          "has the caller's address.",
          "Requests from before the oldest log kept.", "Collect the logs for the days around the other findings.",
          many=True, starts=("access", "error", "httperr", "localhost_access_log", "ssl_request"), ends=(".log", ".txt"),
          where=("under/windows/system32/logfiles/httperr", "under/xampp/apache/logs", "under/apache24/logs",
                 "under/apache2.4/logs", "under/wamp64/logs", "under/nginx/logs", "under/*tomcat*/logs",
                 "under/apache software foundation/*/logs")),
    _rule("web-shell-spot", "remote", "Script page where a web site keeps none",
          "A page that can run code, in aspnet_client or an uploads folder. A site keeps pictures and style files "
          "there, which is why an attacker's web shell is so often found in them.",
          "That it is a web shell. Trawl has not read it, and a few web applications do keep pages in these folders.",
          "Collect the file and read it. Search the web server logs for its name: the first request shows the "
          "address that used it.", weight=3, clock="created", ends=_PAGES,
          where=("under/aspnet_client", "under/inetpub/*/uploads", "under/inetpub/*/*/uploads",
                 "under/inetpub/*/upload", "under/inetpub/*/*/upload")),
    _rule("web-pages", "remote", "Script pages of a web site hosted here",
          "The newest script page under the web server's folders, and how many there are. A web shell is a script "
          "page an attacker adds, so a page newer than the site's last update is where to look.",
          "Whether any page is a web shell. Code can also be added to a page that was already there, which changes "
          "its last changed time and leaves created alone.",
          "List the web folders by created and by last changed, and read the newest pages. Match their times "
          "against the web server logs.", many=True, clock="created", ends=_PAGES, where=("under/inetpub",),
          outside=("under/inetpub/logs",)),
    _rule("aspnet-compiled", "remote", "Pages the web server compiled (ASP.NET)",
          "ASP.NET compiles a page the first time it is asked for and keeps the result here. Created on the newest "
          "file is the last time a new or changed page was first run.",
          "Which page it was: the names are random. The folder is emptied when the site is updated.",
          "Compare the newest times here with the newest script pages and with the web server logs.",
          many=True, clock="created", starts=("app_web_",), ends=(".dll",), where=("under/temporary asp.net files",)),
    _rule("first-signin", "remote", "When each account first signed in here",
          "Windows makes an account's profile the first time it signs in at this machine, at the keyboard or by "
          "Remote Desktop. Created on NTUSER.DAT is that time.",
          "Later sign-ins, or use over the network that makes no profile, such as opening a share.",
          "Check any account whose first sign-in falls in the period you are looking at against the Security log "
          "and the Remote Desktop logs.", clock="created", names=("ntuser.dat",),
          where=("in/users/*", "in/documents and settings/*"),
          outside=("in/users/default", "in/users/default user", "in/users/public")),

    # --------------------------------------------------------------- persistence
    _rule("tasks", "persist", "Scheduled tasks",
          "One file for each scheduled task outside Microsoft's own folder, named after the task. "
          "Created is when the task was registered.",
          "What the task runs: that is inside the file. Most are ordinary updaters.",
          "Open each task file, which is XML, and read its Exec and Author lines.", weight=2, clock="created",
          where=("under/windows/system32/tasks",), outside=("under/windows/system32/tasks/microsoft",),
          times=("Registered", "Last changed")),
    _rule("task-softwareprotection", "persist", "Scheduled task named SoftwareProtection",
          "Some copy-and-paste attack chains register a task with this name to keep their tool running. "
          "The real Windows task lives in Microsoft's own folder under another name.",
          "What it runs, without the file.", "Open the task file and read its Exec line.", weight=3,
          clock="created", names=("softwareprotection",), where=("in/windows/system32/tasks",),
          times=("Registered", "Last changed")),
    _rule("browser-extensions", "persist", "Browser extensions",
          "One manifest for each version of each extension installed in Chrome, Edge or Brave. The newest "
          "created time is the latest install or update. CrashFix arrives as a fake ad blocker extension.",
          "Which extension is which: the folder name is an ID, and the name is inside the manifest.",
          "Collect the Extensions folder and read each manifest.json.", many=True, clock="created",
          times=("Installed or updated", "Last changed"), names=("manifest.json",),
          where=("under/user data/*/extensions",)),
    _rule("job-files", "persist", "Scheduled tasks (old style)",
          "A task set up with the older at or schtasks format.", "What it runs.",
          "Parse the .job file.", weight=2, clock="created", ends=(".job",), where=("in/windows/tasks",)),
    _rule("startup", "persist", "Start-up folder items",
          "Everything in a Start-up folder runs when that user, or any user, signs in.",
          "That it is harmful. Created is when it was put there.",
          "Collect each item. For a shortcut, see what it points to.", weight=2, clock="created",
          where=("under/start menu/programs/startup",), skip=("desktop.ini",)),
    _rule("gp-scripts", "persist", "Start-up, shut-down or sign-in scripts",
          "Scripts Windows runs at start-up, shut-down, sign-in or sign-out under local Group Policy.",
          "Scripts set by the domain, which are kept on the domain controllers.",
          "Collect the scripts and scripts.ini, which lists what runs.", weight=2, clock="created",
          where=("under/windows/system32/grouppolicy/*/scripts",)),
    _rule("office-startup", "persist", "Files Office opens at start-up",
          "Anything in these folders is loaded each time Word or Excel starts.", "That it is harmful.",
          "Collect the files and check them for macros.", weight=2, clock="created",
          where=("under/microsoft/word/startup", "under/microsoft/excel/xlstart")),
    _rule("wmi-repo", "persist", "WMI repository",
          "Where WMI event subscriptions are kept. A subscription can run a command whenever a chosen event happens.",
          "Whether one exists. Last changed moves for many ordinary reasons.",
          "Parse OBJECTS.DATA with PyWMIPersistenceFinder.", names=("objects.data",),
          where=("in/windows/system32/wbem/repository",)),
    _rule("persist-logs", "persist", "Task Scheduler and WMI logs",
          "Tasks being registered, changed and run (106, 140, 200), and WMI subscriptions being made (5861).",
          "Anything older than each log's first record.", _EVTX, many=True, where=_LOGS,
          names=("microsoft-windows-taskscheduler%4operational.evtx", "microsoft-windows-wmi-activity%4operational.evtx")),

    # -------------------------------------------------------- devices and drives
    _rule("usb-log", "devices", "Device set-up log",
          "The first time each USB drive or other device was plugged in, with its serial number, in local time.",
          "Later uses of the same device, or what was copied to it.",
          "Collect the log and search it for USBSTOR. Match serial numbers to the SYSTEM registry file.",
          expect=True, starts=("setupapi.dev",), ends=(".log",), where=("in/windows/inf",)),
    _rule("recent-lnk", "devices", "Recent files shortcuts",
          "A shortcut for each file or folder this user opened, holding the drive it was on, including USB "
          "and network drives. Created is the first time it was opened and last changed the latest.",
          "Files opened by programs rather than by the user.", "Parse the folder with LECmd.", many=True,
          times=("First opened", "Last opened"), ends=(".lnk",),
          where=("under/microsoft/windows/recent", "under/microsoft/office/recent")),
    _rule("jump-lists", "devices", "Jump lists",
          "The files each program opened most recently for this user, with paths and drive serial numbers.",
          "Files opened by programs rather than by the user.", "Parse the folder with JLECmd.", many=True,
          ends=(".automaticdestinations-ms", ".customdestinations-ms")),
    _rule("device-logs", "devices", "Drive and device logs",
          "Drives being connected and removed, with model and serial number (Partition Diagnostic 1006).",
          "What was copied to a drive.", _EVTX, many=True, where=_LOGS,
          names=("microsoft-windows-partition%4diagnostic.evtx", "microsoft-windows-kernel-pnp%4configuration.evtx",
                 "microsoft-windows-driverframeworks-usermode%4operational.evtx")),
    _rule("share-logs", "devices", "Network share logs",
          "Shares this machine connected to, and connections made to its own shares.",
          "Which files were read.", _EVTX, many=True, where=_LOGS,
          names=("microsoft-windows-smbclient%4connectivity.evtx", "microsoft-windows-smbclient%4security.evtx",
                 "microsoft-windows-smbserver%4security.evtx", "microsoft-windows-smbserver%4operational.evtx")),

    # -------------------------------------------------------- passwords and keys
    _rule("browser-logins", "creds", "Passwords saved in Chrome, Edge or Brave",
          "Login Data holds every password the browser has saved for this user. Password-stealing malware "
          "reads it first.",
          _NOT_TAKEN, "If a stealer ran as this user, change every password saved here.", many=True,
          clock="accessed", names=("login data", "login data for account"), where=_CHROMIUM),
    _rule("browser-cookies", "creds", "Browser cookies (signed-in sessions)",
          "Cookies keep the user signed in to web sites. A stolen cookie lets someone else use the session "
          "without the password or the second sign-in step.",
          _NOT_TAKEN, "If a stealer ran as this user, sign the account out everywhere, not only change the password.",
          many=True, clock="accessed", names=("cookies", "cookies.sqlite"), where=_CHROMIUM + _FIREFOX),
    _rule("browser-key", "creds", "Browser encryption key (Local State)",
          "Local State holds the key that unlocks the saved passwords and cookies. A stealer needs this file "
          "as well as Login Data.",
          _NOT_TAKEN, "Treat it as taken if Login Data or Cookies were.", many=True, clock="accessed",
          names=("local state",), where=_CHROMIUM),
    _rule("browser-webdata", "creds", "Saved cards and form entries",
          "Web Data holds saved payment cards, addresses and what was typed into forms.",
          _NOT_TAKEN, "If a stealer ran as this user, tell the card issuer about any card saved here.", many=True,
          clock="accessed", names=("web data",), where=_CHROMIUM),
    _rule("firefox-logins", "creds", "Passwords saved in Firefox",
          "logins.json holds the saved passwords and key4.db the key that unlocks them.",
          _NOT_TAKEN, "If a stealer ran as this user, change every password saved here.", many=True,
          clock="accessed", system="", names=("logins.json", "key4.db"), where=_FIREFOX),
    _rule("win-creds", "creds", "Windows saved credentials and their keys",
          "Passwords Windows saved for shares, Remote Desktop and programs, and the keys that protect them.",
          "That they were read. Windows opens these files itself.",
          "Change the passwords of accounts whose sign-ins were saved on this machine.", many=True,
          clock="accessed", where=("under/microsoft/credentials", "under/microsoft/vault", "under/microsoft/protect")),
    _rule("cloud-keys", "creds", "Cloud and developer keys",
          "Access keys and tokens for AWS, Azure, Google Cloud, Kubernetes or Git, kept in plain files in the "
          "user's profile.",
          "That they were read or used.", "Revoke and reissue each key, then check the provider's own logs for its use.",
          weight=2, clock="accessed", system="",
          names=("credentials", "accesstokens.json", "msal_token_cache.bin", "msal_token_cache.json", "config",
                 ".git-credentials", ".netrc", "_netrc", "application_default_credentials.json", "credentials.db",
                 "access_tokens.db"),
          where=("in/.aws", "in/.azure", "in/.kube", "in/users/*", "in/home/*", "in/root", "under/gcloud")),
    _rule("ssh-private", "creds", "SSH private keys",
          "A private key signs in to servers as its owner. PuTTY keeps them as .ppk files.",
          "That it was copied.", "Replace the key pair and remove the old public key from every server.",
          weight=2, clock="accessed", system="",
          names=("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"), ends=(".ppk",)),
    _rule("password-vault", "creds", "Password manager database",
          "A KeePass or Password Safe file holds every password its owner keeps, behind one main password.",
          "That it was copied, or that the main password is known.",
          "If the file could have been copied, change the main password and the important passwords inside.",
          weight=2, clock="accessed", system="", ends=(".kdbx", ".psafe3")),
    _rule("setup-passwords", "creds", "Set-up files that can hold passwords",
          "Unattended set-up files and old Group Policy files can hold administrator passwords in readable form.",
          "That this one does.", "Read the file. Change any password found in it.", weight=2, clock="accessed",
          names=("unattend.xml", "autounattend.xml", "sysprep.inf", "sysprep.xml", "groups.xml")),
    _rule("wallet-file", "creds", "Cryptocurrency wallet file",
          "wallet.dat is the wallet of Bitcoin Core and programs based on it. Password-stealing malware "
          "looks for it by name.",
          "That it was copied.", "If a stealer ran as this user, move the funds to a new wallet.", weight=2,
          clock="accessed", system="", names=("wallet.dat",)),
    _rule("wallet-apps", "creds", "Cryptocurrency wallet programs",
          "The data folders of the Exodus and Electrum wallets and of the MetaMask browser extension.",
          "That they were copied.", "If a stealer ran as this user, move the funds to a new wallet.", weight=2,
          many=True, clock="accessed", system="",
          where=("under/exodus/exodus.wallet", "under/electrum/wallets",
                 "under/local extension settings/nkbihfbeogaeaoehlefnkodbefgpgknn")),

    # ----------------------------------------------------------- logs and traces
    _rule("event-logs", "traces", "Main Windows event logs",
          "Sign-ins (Security 4624 and 4625), new services (System 7045) and a cleared log (Security 1102).",
          "Anything older than the log's first record. A log much smaller or newer than the others may have been cleared.",
          _EVTX, many=True, expect=True, names=("security.evtx", "system.evtx", "application.evtx"), where=_LOGS),
    _rule("pf-cover", "traces", "A tool that can clear traces ran (Prefetch)",
          "wevtutil can clear event logs, vssadmin and wbadmin can delete shadow copies and backups, "
          "SDelete and cipher can overwrite deleted files, and fsutil can delete the change journal.",
          _PREFETCH_CANNOT + " Windows and backup software run some of these themselves.", _PECMD, weight=2,
          clock="created", times=_RUN_TIMES, where=_PREFETCH, ends=(".pf",),
          starts=_ran("wevtutil.exe", "vssadmin.exe", "wbadmin.exe", "sdelete.exe", "sdelete64.exe", "cipher.exe",
                      "fsutil.exe", "bcdedit.exe")),
    _rule("backdated", "traces", "Program whose created time may have been set back",
          "The created time is earlier than the time the name was written to this folder, and has no fraction "
          "of a second. Tools that change times leave that pattern.",
          "That it was done on purpose: unpacking an archive or copying a file can leave the same pattern.",
          "Compare the two created times in the details, then check the file itself.", weight=2, clock="born",
          check="backdated", pack=6, ends=(".exe", ".dll", ".sys", ".ps1", ".bat", ".scr"),
          where=("under/users", "under/programdata", "under/windows/temp", "under/perflogs"),
          times=("Created, as shown to users", "Last changed")),
    _rule("recycle", "traces", "Recycle Bin records",
          "One $I file for each deleted file, holding its original path and size. Its created time is when the file was deleted.",
          "Files deleted with Shift held down, or from a command line.", "Parse the folder with RBCmd.", many=True,
          clock="created", times=("Deleted", "Last changed"), starts=("$i",), where=("under/$recycle.bin",)),
    _rule("defender", "traces", "Microsoft Defender logs",
          "What Defender scanned and detected, and protection being switched off (events 5001, 5007, 5010 and 5012).",
          "Anything where another security product was in use.", "Collect the MPLog files and the Defender event log.",
          many=True, starts=("mplog-",), ends=(".log",),
          names=("microsoft-windows-windows defender%4operational.evtx",),
          where=("under/windows defender/support",) + _LOGS),
    _rule("defender-hits", "traces", "Microsoft Defender detections",
          "One file for each threat Defender detected. The file's time is the detection.",
          "What was detected: that is inside the file.", "Parse the DetectionHistory files, or read event 1116.",
          weight=2, many=True, where=("under/windows defender/scans/history/service/detectionhistory",)),
    _rule("memory", "traces", "Memory kept on disk",
          "Parts of memory written to disk. A hibernation file can hold running programs and passwords "
          "from the last time the machine slept.",
          "Anything without the file itself.", "Collect hiberfil.sys and any MEMORY.DMP before the machine is used again.",
          many=True, names=("hiberfil.sys", "pagefile.sys", "swapfile.sys", "memory.dmp"), where=("in/", "in/windows")),

    # ----------------------------------------------------------------- Linux, NAS
    _rule("sh-history", "ran", "Shell command history",
          "The commands this account typed, oldest first. Last changed is usually the end of its last session.",
          "When each command ran. A user can switch history off or empty the file.",
          "Collect the file and read it.", weight=2, system="linux",
          names=(".bash_history", ".zsh_history", ".ash_history", ".sh_history")),
    _rule("shm", "ran", "Files in shared memory",
          "Files in /dev/shm live only in memory. Intruders use it so that tools vanish at restart.",
          "That it is harmful: some programs use it for ordinary work.",
          "Collect the files before the machine restarts.", weight=2, system="linux", where=("under/dev/shm",)),
    _rule("tmp-programs", "ran", "Scripts or programs in a temporary folder",
          "Any account can write to these folders, so intruders drop and run tools from them.",
          "That it ran.", "Collect the file and check its hash.", weight=2, system="linux",
          ends=(".sh", ".py", ".pl", ".elf", ".so", ".bin"), where=("in/tmp", "in/var/tmp")),
    _rule("ssh-keys", "persist", "SSH keys allowed to sign in",
          "Each line is a key that can sign in as this account without a password. "
          "Last changed is the last time a key was added or removed.",
          "Who holds each key.", "Collect the file and ask the account's owner to account for every line.",
          weight=2, system="", names=("authorized_keys", "authorized_keys2")),
    _rule("ssh-known", "remote", "SSH servers this account connected to",
          "A line for each server this account has signed in to over SSH.",
          "When, unless there is only one. Names are often stored scrambled.", "Collect the file.",
          system="", names=("known_hosts",)),
    _rule("nix-auth", "remote", "Sign-in logs",
          "Sign-ins and failed attempts, including SSH, with the source address.",
          "Anything older than the oldest log kept.",
          "Collect the logs. Read wtmp and btmp with last and lastb.", many=True, system="linux",
          starts=("auth.log", "secure", "wtmp", "btmp", "lastlog"), where=("in/var/log",)),
    _rule("web-logs", "remote", "Web server logs",
          "Each request to a web site hosted here, with the caller's address.",
          "Requests from before the oldest log kept.", "Collect the logs for the days around the other findings.",
          many=True, system="linux", starts=("access.log", "access_log"),
          where=("under/var/log/nginx", "under/var/log/apache2", "under/var/log/httpd")),
    _rule("cron", "persist", "Scheduled jobs (cron)",
          "Commands set to run on a schedule, for the system or for one account.",
          "That a job is harmful. Read what it runs.", "Collect the files and read each line.", weight=2,
          system="linux", where=("under/var/spool/cron", "in/etc/cron.d")),
    _rule("nix-startup", "persist", "System start-up and schedule files",
          "crontab and rc.local run commands on a schedule or at start-up. Last changed is the last edit.",
          "What was added, without the file.", "Collect the files and compare them with a clean copy.",
          weight=2, system="linux", names=("crontab", "rc.local"), where=("in/etc",)),
    _rule("preload", "persist", "Library forced into every program",
          "ld.so.preload makes every program load the libraries it lists. Most systems do not have the file, "
          "and rootkits use it to hide.",
          "That it is harmful, without reading it.", "Collect it and every library it names.", weight=3,
          system="linux", clock="created", names=("ld.so.preload",), where=("in/etc",)),
    _rule("systemd", "persist", "Services and timers added by an administrator",
          "Units in this folder were put there by hand or by an installer, and start with the system.",
          "That one is harmful.", "Read the ExecStart line of each one you do not recognise.", many=True,
          system="linux", ends=(".service", ".timer"), where=("in/etc/systemd/system",)),
    _rule("nix-accounts", "persist", "Account and sudo files",
          "Last changed is the last time an account, a password or a sudo rule changed.",
          "What changed, without the file.", "Collect the files and look for accounts nobody can explain.",
          many=True, system="linux", names=("passwd", "shadow", "group", "sudoers"), where=("in/etc",)),
    _rule("rsync", "left", "rsync server settings",
          "This machine can serve or receive files over rsync. The settings name the shared folders.",
          "What was copied.", "Collect the files and the rsync log.", system="linux",
          names=("rsyncd.conf", "rsyncd.secrets"), where=("in/etc",)),
    _rule("nix-logs", "traces", "System logs",
          "Services starting and stopping, and messages from the system.",
          "Anything older than the oldest log kept.", "Collect the logs for the days around the other findings.",
          many=True, system="linux", starts=("syslog", "messages"), where=("in/var/log",)),
    _rule("other-history", "traces", "Other history files",
          "Files viewed, edited or fetched, and commands typed into Python or a database client.",
          "Times for each line.", "Collect the files and read them.", many=True, system="linux",
          names=(".viminfo", ".lesshst", ".python_history", ".mysql_history", ".psql_history", ".wget-hsts")),
]

# A drive inside a drive: a system folder below a user's, ProgramData's or the temporary folder. The first group is
# the folder that holds it. Windows.old is this machine's own past, and is not one. A folder with the right name is
# not enough by itself, since anyone can make one: ``findings`` asks for a copied registry file, event log or
# Prefetch file under the same folder before it leaves the others out.
NESTED = (r"^((?:[a-z]:\\)?(?:users\\[^\\]+|programdata|windows\\temp|\$recycle\.bin)(?:\\.*?)??)\\(?:"
          r"(?:[a-z]\\)?(?:windows\\(?:system32|prefetch|appcompat|inf|tasks|temp)|users\\[^\\]+|programdata\\microsoft|\$recycle\.bin|inetpub)"
          r"|[a-z]\\(?:program files(?: \(x86\))?|programdata|windows))(?:\\|$)")

# Files of a rule marked ``pack`` belong together when each arrived within this many seconds of the one before.
TOGETHER = 300

# Why a finding looks ordinary: for these rules, in a folder like this (or this many files at once).
# Each names what usually puts the file there, by its whole path and not by one folder's name: an intruder can call a
# folder anything. They can still use the real one, which is why the finding is listed. ``copy`` asks for a file
# inside a copy of a drive that was found to be one.
CALM = [
    {"rules": ["portable-python"], "where": r"^(?:[a-z]:\\)?users\\(?!public\\)[^\\]+\\(?:(?!appdata\\|downloads\\)(?:.*\\)?\.?venv\\scripts"
     r"|appdata\\(?:local\\programs\\python\\python\d+(?:-\d+)?|(?:local|roaming)\\uv\\(?:python\\cpython-[^\\]+(?:\\lib\\venv\\scripts\\nt)?|tools\\[^\\]+\\scripts|cache\\.+)"
     r"|local\\pypoetry\\cache\\virtualenvs\\[^\\]+\\scripts)|(?:pipx|\.local\\pipx)\\venvs\\[^\\]+\\scripts"
     r"|\.virtualenvs\\[^\\]+\\scripts|\.pyenv\\pyenv-win\\versions\\[^\\]+|(?:mini|ana)conda\d?(?:\\envs\\[^\\]+)?)$",
     "files": 0, "why": "It is part of a programming environment that a developer's tool set up."},
    {"rules": ["backdated"], "where": r"^(?:[a-z]:\\)?(?:users\\[^\\]+\\appdata\\local\\microsoft|program files)\\winget\\packages\\[^\\]+_microsoft\.winget\.source_8wekyb3d8bbwe(?:\\|$)",
     "files": 0, "why": "Windows' own package manager, winget, unpacked it here."},
    {"rules": ["ssh-private"], "where": r"^(?:[a-z]:\\)?users\\[^\\]+\\\.ollama$", "files": 0, "why": "Ollama makes this key for itself when it is installed."},
    {"rules": ["backdated"], "where": "", "files": 6,
     "why": "Many files under one folder arrived within minutes of each other with this pattern, which is what unpacking an installer or an archive leaves."},
    {"rules": ["driver-abuse"], "where": r"^(?:[a-z]:\\)?program files(?: \(x86\))?\\(?:msi afterburner|msi|rivatuner statistics server|evga|asus|gigabyte|asrock|cpuid|techpowerup|openhardwaremonitor|fancontrol|process hacker 2|systeminformer|dell|hp|lenovo|intel|amd)(?:\\|$)", "files": 0,
     "why": "It sits with an installed program that brings a driver like this. A driver an attacker brings is usually in a user, temporary or Windows folder."},
    # Files a rule finds by name alone, inside a copy of another drive.
    {"rules": ["ps-history", "anydesk", "teamviewer", "rclone", "transfer-config", "activity", "ssh-known", "ssh-keys", "ssh-private",
               "firewall-log", "browser-firefox", "screenconnect", "remote-tools", "tool-transfer", "setup-passwords"],
     "where": "", "files": 0, "copy": True, "why": "It is inside a copy of another drive that is kept in a folder here, so it is about that machine and not this one."},
]

_SPECIAL = re.compile(r"[.^$+?()\[\]{}|\\]")


def _folders(patterns: list[str]) -> str:
    """The folder patterns as one regular expression, for a lower-cased path."""
    out = []
    for p in patterns:
        kind, _, rest = p.partition("/")
        if not rest:
            out.append(r"^(?:[a-z]:)?$")  # the top of the drive
            continue
        body = r"\\".join(_SPECIAL.sub(lambda m: "\\" + m[0], part).replace("*", r"[^\\]*")
                          for part in rest.split("/"))
        out.append(r"(?:^|\\)" + body + (r"(?:\\|$)" if kind == "under" else "$"))
    return "|".join(out)


def _alike(names: list[str]) -> str:
    """The names with a ``?`` in them, as regex text."""
    return "|".join("^" + "".join("[a-z0-9]" if c == "?" else _SPECIAL.sub(lambda m: "\\" + m[0], c) for c in name) + "$"
                    for name in names if "?" in name)


def table() -> dict:
    """Everything the page and the worker need, with folder patterns as regex text."""
    return {
        "cap": CAP,
        "nested": NESTED,
        "together": TOGETHER,
        "names": NAMES,
        "calm": CALM,
        "questions": [{"id": q, "title": title, "ask": ask} for q, title, ask in QUESTIONS],
        "rules": [{**r, "where": _folders(r["where"]), "outside": _folders(r["outside"]), "skip_like": _alike(r["skip"])} for r in RULES],
    }


def catalogue() -> dict:
    """The table without the matching parts: what the page shows."""
    shown = ("id", "question", "title", "shows", "cannot", "next", "weight", "clock", "many", "times", "system", "expect")
    return {"cap": CAP, "questions": table()["questions"], "rules": [{k: r[k] for k in shown} for r in RULES]}


def when(rule: dict, created: str, modified: str, changed: str, born: str, accessed: str = "") -> str:
    """The time a finding sits at: the one its rule goes by, or the next best."""
    order = {"created": (created, modified), "accessed": (accessed, modified, created),
             "born": (born, modified, created)}.get(rule["clock"], (modified, created))
    return next((t for t in (*order, born, changed) if t), "")


_CALM = [(frozenset(c["rules"]), re.compile(c["where"]), c["files"], c.get("copy", False), c["why"]) for c in CALM]


def calm(rule: str, folder: str, files: int, flags: str = "") -> str:
    """Why this finding looks ordinary, or nothing."""
    low = folder.lower()
    return next((why for rules, where, least, copy, why in _CALM
                 if rule in rules and files >= least and (not copy or "c" in flags) and where.search(low)), "")


_STAMP = re.compile(r"(\d{4})-(\d\d)-(\d\d)(?:[ T](\d\d):(\d\d)(?::(\d\d))?)?")


def _seconds(text: str) -> int:
    """A time as seconds, or 0. The worker's ``secondsOf``."""
    m = _STAMP.match(text)
    try:
        s = calendar.timegm(tuple(int(x or 0) for x in m.groups())) if m else 0
    except ValueError:
        return 0
    return s if 0 < s < 4294967296 else 0


def _pack_of(folder: str) -> str:
    """The folder that things unpacked together share: the program's own folder, as near as the path shows it."""
    parts = re.sub(r"^[a-z]:\\", "", folder.lower()).split("\\")
    if parts[0] == "programdata":
        return "\\".join(parts[:3 if len(parts) > 1 and parts[1] in ("microsoft", "package cache") else 2])
    return "\\".join(parts[:6 if len(parts) > 4 and parts[4] in ("programs", "temp", "packages", "microsoft") else 5])


class Spotter:
    """Takes every file in a listing and keeps the ones a rule is about."""

    def __init__(self) -> None:
        self.rules = table()["rules"]
        self.by_name: dict[str, list[int]] = defaultdict(list)
        self.by_end: dict[str, list[int]] = defaultdict(list)
        placed: list[int] = []
        for i, r in enumerate(self.rules):
            r["_names"] = frozenset(r["names"])
            r["_skip"] = frozenset(r["skip"])
            r["_skip_like"] = re.compile(r["skip_like"]) if r["skip_like"] else None
            r["_starts"], r["_ends"] = tuple(r["starts"]), tuple(r["ends"])
            r["_outside"] = re.compile(r["outside"]) if r["outside"] else None
            if r["where"]:
                r["_where"] = re.compile(r["where"])
                placed.append(i)
                continue
            for name in r["names"]:
                self.by_name[name].append(i)
            if any("." not in end for end in r["ends"]):
                raise ValueError(f"{r['id']}: an ending needs an extension when the rule has no folder")
            for ext in sorted({end[end.rindex("."):] for end in r["ends"]}):
                self.by_end[ext].append(i)
            if not r["names"] and not r["ends"]:
                raise ValueError(f"{r['id']}: a rule with no folder needs names or endings")
        self.placed = placed
        self._any_place = re.compile("|".join(f"(?:{self.rules[i]['where']})" for i in placed))
        self._nested = re.compile(NESTED)
        self._here: dict[str, tuple[int, ...]] = {}
        self.found: dict[tuple, list] = {}
        self.examined = self.gone = 0

    def _pattern(self, r: dict, low: str) -> bool:
        if not r["_starts"] and not r["_ends"]:
            return not r["_names"]  # no pattern at all: every file in the rule's folders
        return (not r["_starts"] or low.startswith(r["_starts"])) and (not r["_ends"] or low.endswith(r["_ends"]))

    def see(self, folder: str, name: str, size: int, modified: str, created: str = "", changed: str = "",
            born: str = "", gone: bool = False, zero: bool = False, accessed: str = "") -> None:
        self.examined += 1
        if gone:
            self.gone += 1
        low = name.lower()
        here = self._here.get(folder)
        if here is None:
            path = folder.lower()
            here = tuple(i for i in self.placed if self.rules[i]["_where"].search(path)
                         and (self.rules[i]["check"] != "copy" or self._nested.search(path))) if self._any_place.search(path) else ()
            self._here[folder] = here
        named = self.by_name.get(low)
        dot = low.rfind(".")
        ended = self.by_end.get(low[dot:]) if dot >= 0 else None
        if not (named or ended or here):
            return  # nearly every file leaves here
        hits = list(named or ())
        hits += [i for i in ended or () if self._pattern(self.rules[i], low)]
        hits += [i for i in here if low in self.rules[i]["_names"] or self._pattern(self.rules[i], low)]
        if not hits:
            return
        path = folder.lower()
        back = bool(created and born and created < born)
        for i in dict.fromkeys(hits):
            r = self.rules[i]
            if (low in r["_skip"] or (r["_skip_like"] and size <= 1024 and r["_skip_like"].search(low)) or size < r["min_size"]
                    or (r["_outside"] and r["_outside"].search(path))):
                continue
            if r["check"] == "backdated" and not (back and zero):
                continue
            at = when(r, created, modified, changed, born, accessed)
            row = [i, folder, name, size, created, modified, changed, born, int(gone),
                   ("b" if back else "") + ("z" if zero and created else ""), at, accessed]
            key = (i, path, low, int(gone))
            old = self.found.get(key)
            if old is None or at >= old[10]:
                self.found[key] = row

    def _root(self, folder: str) -> str:
        """The folder that holds what looks like a drive, for a folder inside one."""
        m = self._nested.search(folder.lower())
        return m[1] if m else ""

    def _kept(self) -> dict[int, list[list]]:
        """What was found, by rule. A copy of a drive is one finding, so its files are left out of the others."""
        roots = {self._root(row[1]) for row in self.found.values() if self.rules[row[0]]["check"] == "copy"}
        by_rule: dict[int, list[list]] = defaultdict(list)
        for row in self.found.values():
            r = self.rules[row[0]]
            if roots and r["check"] != "copy" and self._root(row[1]) in roots:
                if r["where"]:
                    continue
                row = [*row[:9], row[9] + "c", *row[10:]]
            by_rule[row[0]].append(row)
        return by_rule

    def _groups(self, rule: dict, rows: list[list]) -> list[list[list]]:
        if rule["many"]:
            return [rows]
        if not rule["pack"]:
            return [[r] for r in rows]
        packs: dict[str, list[int]] = {}
        for n, r in enumerate(rows):
            packs.setdefault(_pack_of(r[1]), []).append(n)
        of: dict[int, list[int]] = {}
        for pack in packs.values():
            group, last = [], 0
            for n in sorted(pack, key=lambda n: _seconds(rows[n][7])):
                at = _seconds(rows[n][7])
                if not at or at - last > TOGETHER:
                    group = []
                group.append(n)
                of[n], last = group, at
        out = []
        for n, r in enumerate(rows):
            if len(of[n]) < rule["pack"]:
                out.append([r])
            elif min(of[n]) == n:
                out.append([rows[k] for k in sorted(of[n])])
        return out

    def findings(self) -> list[dict]:
        """One row per finding: the newest ``CAP`` of a rule, or one row for a rule marked ``many``.

        For a rule with ``pack``, that many that arrived together under one folder are one finding too: the newest
        of them, with the names of the others in ``names``.
        """
        by_rule = self._kept()
        out = []
        for i in sorted(by_rule):
            rows = sorted(by_rule[i], key=lambda r: (r[1].lower(), r[2].lower(), r[8]))
            rows.sort(key=lambda r: r[10], reverse=True)  # newest first; the sort is stable
            rule = self.rules[i]
            for group in self._groups(rule, rows)[:CAP]:
                r, dated = group[0], [x[10] for x in group if x[10]]
                out.append({"rule": rule["id"], "folder": r[1], "name": r[2], "size": r[3], "created": r[4],
                            "modified": r[5], "changed": r[6], "born": r[7], "accessed": r[11], "gone": r[8], "flags": r[9],
                            "when": r[10], "files": len(group), "first": min(dated) if len(group) > 1 and dated else "",
                            "names": [x[1] + "\\" + x[2] for x in group[1:NAMES + 1]]})
        return out

    def summary(self) -> dict:
        return {"examined": self.examined, "gone": self.gone,
                "totals": {self.rules[i]["id"]: len(rows) for i, rows in sorted(self._kept().items())}}
