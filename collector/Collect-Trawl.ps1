<#
.SYNOPSIS
    Collect-Trawl.ps1 - read-only triage collector for Trawl.

.DESCRIPTION
    Collects, into one zip, what Trawl reads from a Windows machine:

      Live\        the state of the running system (processes, connections,
                   services, tasks, autoruns, accounts, shares, Defender ...)
      Live\files.csv   a listing of every file on the drive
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
    Also copy the settings of rclone, WinSCP and FileZilla, and saved Remote
    Desktop files (*.rdp in each user's Documents and Desktop). They can hold
    saved passwords or tokens, so they are left out unless this is given.
    Without it, the ones that are there are named in collection.json.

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
    [switch]$NoCloud
)

$ErrorActionPreference = 'Stop'

$script:ToolName = 'Collect-Trawl.ps1'
$script:ToolVersion = '0.1.0'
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
$script:Quiet = 0           # per-file problems are counted, not printed one by one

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
    $script:Quiet = 0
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
function Invoke-Step([string]$Name, [scriptblock]$Action) {
    Write-Host ('  ' + $Name)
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
    param([string]$Rel, [switch]$Optional, [switch]$Locked, [string]$RegKey = '')
    $src = $script:Root + $Rel
    $relOut = $script:DriveLetter + '\' + $Rel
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
        return 'copy'
    } catch { $first = $_ }

    Remove-PartialFile $dest
    if (Test-NotFound $first) {
        if (-not $Optional) { Add-CollectionError 'copy' $src 'not found' }
        return ''
    }
    $why = Get-ErrText $first
    if (Test-Malware $first) {
        Add-CollectionError 'copy' $src ($why + ' A security product refused this, so no other way of reading it was tried.')
        $script:Quiet++
        return ''
    }
    if (-not $Locked) {
        Add-CollectionError 'copy' $src $why
        $script:Quiet++
        return ''
    }
    if (-not $script:Elevated) {
        Add-CollectionError 'copy' $src ($why + ' The shadow copy and reg save fallbacks need an administrator prompt, so they were not tried.')
        $script:Quiet++
        return ''
    }
    # esentutl and reg are run from the real System32, so they are given the real path.
    $res = Copy-LockedFile $src $dest $RegKey
    if ($res.Method -eq '') {
        Add-CollectionError 'copy' $src ($why + ' Then: ' + (@($res.Tried) -join '; '))
        $script:Quiet++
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
        else { Add-CollectionError 'list' $dir (Get-ErrText $_) }
        return
    }
    foreach ($full in $names) {
        $name = [System.IO.Path]::GetFileName($full)
        if ($name -like $Pattern) { [void](Save-File -Rel ($RelDir + '\' + $name)) }
    }
}

# Paths under the root that match a pattern, where "*" stands for any
# characters inside one name. Links are not followed and a folder that is not
# there is normal. A last part without "*" is only checked for with -MustExist.
# Nothing is opened. A folder that cannot be listed is reported once.
function Find-Paths {
    param([string]$Pattern, [switch]$MustExist)
    $parts = $Pattern.Split('\')
    $found = @('')
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $part = $parts[$i]
        $last = $i -eq $parts.Count - 1
        $next = New-Object System.Collections.ArrayList
        foreach ($base in $found) {
            $prefix = $base
            if ($base -ne '') { $prefix = $base + '\' }
            if (-not $part.Contains('*') -and -not ($last -and $MustExist)) { [void]$next.Add($prefix + $part); continue }
            $dir = $script:Root + $base
            try { $items = (New-Object System.IO.DirectoryInfo((Get-LongPath (Get-ReadPath $dir)))).GetFileSystemInfos() }
            catch {
                if (-not (Test-NotFound $_) -and -not $script:ListFailed.ContainsKey($dir)) {
                    $script:ListFailed[$dir] = $true
                    Add-CollectionError 'list' $dir (Get-ErrText $_)
                }
                continue
            }
            foreach ($it in $items) {
                if ($it.Name -notlike $part) { continue }
                $attr = [int]$it.Attributes
                $isDir = ($attr -band 16) -ne 0
                if ($last) { if (-not $isDir) { [void]$next.Add($prefix + $it.Name) } }
                elseif ($isDir -and ($attr -band 1024) -eq 0) { [void]$next.Add($prefix + $it.Name) }
            }
        }
        $found = $next.ToArray()
    }
    return $found
}

# Collects every file that matches the patterns. None of them has to be there.
function Save-Patterns([string[]]$Patterns, [switch]$Locked) {
    foreach ($p in $Patterns) {
        foreach ($rel in @(Find-Paths $p)) { [void](Save-File -Rel $rel -Optional -Locked:$Locked) }
    }
}

# Every file below a folder. Reparse-point folders are not followed.
function Save-Tree {
    param([string]$RelDir, [switch]$Optional)
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($RelDir)
    $top = $true
    while ($stack.Count -gt 0) {
        $rel = $stack.Pop()
        $dir = $script:Root + $rel
        $items = $null
        try { $items = (New-Object System.IO.DirectoryInfo((Get-ReadPath $dir))).GetFileSystemInfos() }
        catch {
            if (Test-NotFound $_) { if (-not ($Optional -and $top)) { Add-CollectionError 'list' $dir 'folder not found' } }
            else { Add-CollectionError 'list' $dir (Get-ErrText $_) }
            $top = $false
            continue
        }
        $top = $false
        foreach ($it in $items) {
            $attr = [int]$it.Attributes
            if (($attr -band 16) -ne 0) {
                if (($attr -band 1024) -eq 0) { $stack.Push($rel + '\' + $it.Name) }
            } else {
                [void](Save-File -Rel ($rel + '\' + $it.Name))
            }
        }
    }
}

function Invoke-FileCollection {
    Write-Host ('Files from ' + $script:Root + ':')
    $before = $script:Files.Count

    Invoke-Step 'Prefetch' { Save-Matching -RelDir 'Windows\Prefetch' -Pattern '*.pf' }

    Invoke-Step 'Recycle Bin records ($I only, never the $R contents)' {
        $bin = $script:Root + '$Recycle.Bin'
        $sids = $null
        try { $sids = (New-Object System.IO.DirectoryInfo($bin)).GetDirectories() }
        catch {
            if (Test-NotFound $_) { Add-CollectionError 'list' $bin 'folder not found' } else { Add-CollectionError 'list' $bin (Get-ErrText $_) }
            return
        }
        foreach ($d in $sids) {
            if (([int]$d.Attributes -band 1024) -ne 0) { continue }
            Save-Matching -RelDir ('$Recycle.Bin\' + $d.Name) -Pattern '$I*'
        }
    }

    Invoke-Step 'Event logs' { Save-Matching -RelDir 'Windows\System32\winevt\Logs' -Pattern '*.evtx' }
    Invoke-Step 'Scheduled task files' { Save-Tree -RelDir 'Windows\System32\Tasks' }
    Invoke-Step 'SRUM database' { [void](Save-File -Rel 'Windows\System32\sru\SRUDB.dat' -Locked) }
    Invoke-Step 'Amcache' { Save-Hive -Rel 'Windows\AppCompat\Programs\Amcache.hve' }

    Invoke-Step 'System registry hives' {
        $hives = @('SYSTEM', 'SOFTWARE')
        if ($script:IncludeSecrets) { $hives += @('SAM', 'SECURITY') }
        foreach ($h in $hives) {
            $key = ''
            if ($script:IsLiveRoot) { $key = 'HKLM\' + $h }
            Save-Hive -Rel ('Windows\System32\config\' + $h) -RegKey $key
        }
    }

    Invoke-Step 'User hives, recent items and PowerShell history' {
        $usersDir = $script:Root + 'Users'
        $dirs = $null
        try { $dirs = (New-Object System.IO.DirectoryInfo($usersDir)).GetDirectories() }
        catch { Add-CollectionError 'list' $usersDir (Get-ErrText $_); return }
        # reg save needs the SID of a loaded hive; match profile folders to SIDs.
        $sidOf = @{}
        $loaded = @{}
        if ($script:IsLiveRoot) {
            foreach ($prof in Get-UserProfiles) { $sidOf[$prof.Path.ToLowerInvariant()] = $prof.Sid }
            foreach ($s in Get-LoadedUserSids) { $loaded[$s] = $true }
        }
        foreach ($d in $dirs) {
            if (([int]$d.Attributes -band 1024) -ne 0) { continue }   # "All Users", "Default User" are links
            $u = 'Users\' + $d.Name
            $sid = [string]$sidOf[($script:Root + $u).ToLowerInvariant()]
            $k1 = ''; $k2 = ''
            if ($sid -ne '' -and $loaded.ContainsKey($sid)) { $k1 = 'HKU\' + $sid; $k2 = 'HKU\' + $sid + '_Classes' }
            Save-Hive -Rel ($u + '\NTUSER.DAT') -RegKey $k1 -Optional
            Save-Hive -Rel ($u + '\AppData\Local\Microsoft\Windows\UsrClass.dat') -RegKey $k2 -Optional
            Save-Tree -RelDir ($u + '\AppData\Roaming\Microsoft\Windows\Recent') -Optional
            [void](Save-File -Rel ($u + '\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt') -Optional)
        }
    }

    # The history file only. Cookies, saved passwords and the cache are in other
    # files of the same folder and are never taken.
    Invoke-Step 'Browser history' {
        Save-Patterns -Locked -Patterns @(
            'Users\*\AppData\Local\Google\Chrome\User Data\*\History',
            'Users\*\AppData\Local\Microsoft\Edge\User Data\*\History',
            'Users\*\AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite'
        )
    }
    Invoke-Step 'User Access Logging (Windows Server only)' { Save-Patterns -Locked -Patterns @('Windows\System32\LogFiles\Sum\*.mdb') }
    Invoke-Step 'Remote tool logs' {
        Save-Patterns -Locked -Patterns @(
            'ProgramData\AnyDesk\ad_svc.trace',
            'ProgramData\AnyDesk\connection_trace.txt',
            'Users\*\AppData\Roaming\AnyDesk\ad.trace',
            'Users\*\AppData\Roaming\AnyDesk\connection_trace.txt',
            'Program Files\TeamViewer\Connections_incoming.txt',
            'Program Files (x86)\TeamViewer\Connections_incoming.txt',
            'Users\*\AppData\Roaming\TeamViewer\Connections.txt'
        )
    }
    Invoke-Step 'Device log and hosts file' {
        Save-Patterns -Locked -Patterns @('Windows\INF\setupapi.dev.log', 'Windows\INF\setupapi.dev.*.log')
        Save-Patterns -Patterns @('Windows\System32\drivers\etc\hosts')
    }
    # Named one by one: a private key in the same folder must never match.
    Invoke-Step 'SSH known hosts and authorised keys (never private keys)' {
        Save-Patterns -Patterns @('Users\*\.ssh\known_hosts', 'Users\*\.ssh\authorized_keys', 'ProgramData\ssh\administrators_authorized_keys')
    }
    Invoke-Step 'Tool settings' {
        $settings = @(
            'Users\*\AppData\Roaming\rclone\rclone.conf',
            'Users\*\.config\rclone\rclone.conf',
            'Users\*\AppData\Roaming\WinSCP.ini',
            'Users\*\AppData\Roaming\FileZilla\sitemanager.xml',
            'Users\*\AppData\Roaming\FileZilla\recentservers.xml',
            'Users\*\Documents\*.rdp',
            'Users\*\Desktop\*.rdp'
        )
        if ($script:IncludeToolSettings) { Save-Patterns -Patterns $settings; return }
        # Not asked for: only say which are there, so somebody can go back for them.
        $there = @(foreach ($p in $settings) { Find-Paths $p -MustExist })
        if ($there.Count -eq 0) { return }
        Write-Host ('    {0} found and NOT collected; they can hold saved passwords. Use -IncludeToolSettings to take them:' -f $there.Count)
        foreach ($rel in $there) {
            $path = $script:Root + $rel
            Write-Host ('    ' + $path)
            [void]$script:NotCollected.Add(@{ Source = $path; Reason = 'tool settings, which can hold saved passwords or tokens; use -IncludeToolSettings to collect' })
        }
        [void]$script:Notes.Add(('{0} tool settings files are on this machine and were NOT collected, because they can hold saved passwords or tokens. notCollected lists them. Use -IncludeToolSettings to collect them.' -f $there.Count))
    }

    Write-Host ('  {0} files copied' -f ($script:Files.Count - $before))
    if ($script:Quiet -gt 0) { Write-Host ('  {0} files could not be read; each is listed in collection.json' -f $script:Quiet) }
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
    [void]$sb.Append('  "notCollected": [' + $nl + (@($left) -join (',' + $nl)) + $nl + '  ]' + $nl + '}' + $nl)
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
    $script:Elevated = Test-Elevated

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
    [void]$script:Notes.Add('Read-only collection. Not collected: document contents, Recycle Bin $R contents, memory.')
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

    $info = @{
        Host = $hostName
        StartedUtc = $started.ToString('yyyy-MM-ddTHH:mm:ssZ', $script:Inv)
        EndedUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', $script:Inv)
        Elevated = $script:Elevated
        Parameters = @{
            out = $outDir; drive = $script:DriveLetter; includeSecrets = [bool]$IncludeSecrets; includeToolSettings = [bool]$IncludeToolSettings
            liveOnly = [bool]$LiveOnly; noZip = [bool]$NoZip; noListing = [bool]$NoListing; noCloud = [bool]$NoCloud
        }
    }
    try { Remove-Unrecorded } catch { }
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
    Write-Host ('Wrote ' + $result)
    Write-Host ('{0} files, {1} problems noted in collection.json' -f $script:Files.Count, $script:Errors.Count)
    Write-Host $missing
    Write-Host 'The collection holds sensitive data. Handle it as evidence.'
    return $exit
}

# Dot-sourcing the script (". .\Collect-Trawl.ps1") only defines the
# functions above; the tests use that. Run normally, it collects.
if ($MyInvocation.InvocationName -eq '.') { return }
$code = @(Invoke-Main)
exit [int]$code[$code.Count - 1]
