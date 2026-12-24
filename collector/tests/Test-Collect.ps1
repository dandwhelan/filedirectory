<#
.SYNOPSIS
    Tests for Collect-Trawl.ps1 that need no administrator rights.

.DESCRIPTION
    Builds a small made-up folder tree under -Work, then runs the script's
    own listing, copying, manifest and zip code on it. Nothing from the real
    machine is collected and nothing outside -Work is written or removed.

    It does not test the live data, the shadow copy (esentutl /vss) fallback
    or the reg save fallback: those need a real system and administrator rights.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Collect.ps1 -Work C:\Temp\trawl-test
#>
param([Parameter(Mandatory = $true)][string]$Work)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. ([System.IO.Path]::Combine((Split-Path -Parent $here), 'Collect-Trawl.ps1'))   # defines the functions, collects nothing

$script:Failed = 0
$script:Passed = 0
function Check([string]$What, [bool]$Ok) {
    if ($Ok) { $script:Passed++ } else { $script:Failed++; Write-Host ('FAIL  ' + $What) }
}
function New-TestFile([string]$Rel, [string]$Text) {
    $p = '\\?\' + $script:Tree + $Rel
    [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($p))
    [System.IO.File]::WriteAllText($p, $Text, $script:Utf8)
}
function Get-Sha256Text([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}
# Runs the file collection on the made-up tree into a new staging folder.
function Start-TestCollection([string]$Name, [bool]$Secrets, [bool]$ToolSettings = $false) {
    Reset-Collection
    $script:Stage = [System.IO.Path]::Combine($script:Base, $Name)
    $script:LiveDir = [System.IO.Path]::Combine($script:Stage, 'Live')
    [void][System.IO.Directory]::CreateDirectory($script:LiveDir)
    $script:Root = $script:Tree
    $script:DriveLetter = 'C'
    $script:IsLiveRoot = $false
    $script:Elevated = $false          # so the fallbacks are never run by a test
    $script:IncludeSecrets = $Secrets
    $script:IncludeToolSettings = $ToolSettings
    $script:IncludeScreens = $false
    $script:SkipListing = $false
    $script:OnlyLive = $false
    $script:WebLogDays = 60
    $script:WebLogMaxMB = 2048
    $script:SystemRootDrive = $false
    $script:TranscriptFolder = ''
    Invoke-FileCollection
}

$Work = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Work)
[void][System.IO.Directory]::CreateDirectory($Work)
$script:Base = [System.IO.Path]::Combine($Work, ('t' + [guid]::NewGuid().ToString('N')))   # always new, so nothing that was there can be removed
$script:Tree = $script:Base + '\tree\'
[void][System.IO.Directory]::CreateDirectory($script:Tree)
Write-Host ('PowerShell {0}, work folder {1}' -f $PSVersionTable.PSVersion, $script:Base)

# --- the made-up tree -------------------------------------------------------
$sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
$accent = 'caf' + [char]0xE9 + ' ' + [char]0x65E5 + [char]0x672C + '.lnk'       # a name outside ASCII
$long = ('a' * 60 + '\') * 5                                                   # makes a path over 260 characters
$wanted = @(
    'Windows\Prefetch\CMD.EXE-0BD30981.pf',
    'Windows\Prefetch\POWERSHELL.EXE-022A1004.pf',
    ('$Recycle.Bin\' + $sid + '\$IABC123.txt'),
    ('$Recycle.Bin\' + $sid + '\$IXYZ789'),
    'Windows\System32\winevt\Logs\Security.evtx',
    'Windows\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx',
    'Windows\System32\Tasks\Top Task',
    'Windows\System32\Tasks\Microsoft\Windows\Demo\Task One',
    'Windows\System32\sru\SRUDB.dat',
    'Windows\AppCompat\Programs\Amcache.hve',
    'Windows\AppCompat\Programs\Amcache.hve.LOG1',
    'Windows\System32\config\SYSTEM',
    'Windows\System32\config\SYSTEM.LOG1',
    'Windows\System32\config\SYSTEM.LOG2',
    'Windows\System32\config\SOFTWARE',
    'Users\alice\NTUSER.DAT',
    'Users\alice\NTUSER.DAT.LOG1',
    'Users\alice\AppData\Local\Microsoft\Windows\UsrClass.dat',
    'Users\alice\AppData\Roaming\Microsoft\Windows\Recent\report.docx.lnk',
    ('Users\alice\AppData\Roaming\Microsoft\Windows\Recent\' + $accent),
    'Users\alice\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\5f7b5f1e01b83767.automaticDestinations-ms',
    ('Users\alice\AppData\Roaming\Microsoft\Windows\Recent\' + $long + 'deep.lnk'),
    'Users\alice\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Default\History',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Profile 1\History',
    'Users\alice\AppData\Local\Microsoft\Edge\User Data\Default\History',
    'Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\ab12cd34.default-release\places.sqlite',
    'Windows\System32\LogFiles\Sum\Current.mdb',
    'Windows\System32\LogFiles\Sum\{11111111-2222-3333-4444-555555555555}.mdb',
    'ProgramData\AnyDesk\ad_svc.trace',
    'ProgramData\AnyDesk\connection_trace.txt',
    'Users\alice\AppData\Roaming\AnyDesk\ad.trace',
    'Users\alice\AppData\Roaming\AnyDesk\connection_trace.txt',
    'Program Files\TeamViewer\Connections_incoming.txt',
    'Program Files (x86)\TeamViewer\Connections_incoming.txt',
    'Users\alice\AppData\Roaming\TeamViewer\Connections.txt',
    'Windows\INF\setupapi.dev.log',
    'Windows\INF\setupapi.dev.20240102_030405.log',
    'Windows\System32\drivers\etc\hosts',
    'Users\alice\.ssh\known_hosts',
    'Users\alice\.ssh\authorized_keys',
    'ProgramData\ssh\administrators_authorized_keys'
)
# Only with -IncludeToolSettings: these can hold saved passwords.
$settings = @(
    'Users\alice\AppData\Roaming\rclone\rclone.conf',
    'Users\alice\.config\rclone\rclone.conf',
    'Users\alice\AppData\Roaming\WinSCP.ini',
    'Users\alice\AppData\Roaming\FileZilla\sitemanager.xml',
    'Users\alice\AppData\Roaming\FileZilla\recentservers.xml',
    'Users\alice\Documents\Default.rdp',
    'Users\alice\Desktop\server one.rdp'
)
$secret = @('Windows\System32\config\SAM', 'Windows\System32\config\SECURITY')
$never = @(
    'Windows\Prefetch\NOTES.txt',
    ('$Recycle.Bin\' + $sid + '\$RABC123.txt'),            # the deleted file itself: never collected
    ('$Recycle.Bin\' + $sid + '\desktop.ini'),
    'Windows\System32\config\DEFAULT',
    'Users\alice\Documents\secret plan, v2.docx',          # a document, and a comma for the CSV
    'ProgramData\app\settings.ini',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Local State',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Cache\History',
    'Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\ab12cd34.default-release\cookies.sqlite',
    'Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\ab12cd34.default-release\logins.json',
    'Users\alice\.ssh\id_ed25519',
    'Users\alice\.ssh\id_rsa',
    'Users\alice\.ssh\work_key',
    'Users\alice\.ssh\config',
    'ProgramData\ssh\ssh_host_ed25519_key',
    'Windows\INF\setupapi.setup.log',
    'Users\alice\Documents\folder\deeper.rdp'
)
$n = 0
foreach ($rel in ($wanted + $secret + $settings + $never)) { $n++; New-TestFile $rel ('made-up file {0}: {1}' -f $n, $rel) }
[void][System.IO.Directory]::CreateDirectory($script:Tree + 'Users\bob')    # a profile with no hive: not an error
[void][System.IO.Directory]::CreateDirectory($script:Tree + 'Empty')
# A junction, as "C:\Users\All Users" is on a real system. Nothing may be listed or copied through it.
$junction = $script:Tree + 'Users\All Users'
$haveJunction = $false
try { [void](New-Item -ItemType Junction -Path $junction -Target ($script:Tree + 'ProgramData') -ErrorAction Stop); $haveJunction = $true }
catch { Write-Host ('note: no junction could be made here, so that check is skipped: ' + (Get-ErrText $_)) }
$stamp = New-Object System.DateTime(2021, 3, 4, 5, 6, 7, [System.DateTimeKind]::Utc)
$stamp = $stamp.AddTicks(1234567)
[System.IO.File]::SetLastWriteTimeUtc($script:Tree + 'Windows\Prefetch\CMD.EXE-0BD30981.pf', $stamp)
$all = $wanted + $secret + $settings + $never
[System.IO.File]::SetAttributes($script:Tree + 'Users\alice\Documents\Default.rdp', [System.IO.FileAttributes]::Hidden)    # as Windows makes it

# --- small helpers ------------------------------------------------------------
Check 'csv: plain text is left alone' ((ConvertTo-CsvField 'abc') -ceq 'abc')
Check 'csv: comma is quoted' ((ConvertTo-CsvField 'a,b') -ceq '"a,b"')
Check 'csv: quote is doubled' ((ConvertTo-CsvField 'say "hi"') -ceq '"say ""hi"""')
Check 'csv: line break is quoted' ((ConvertTo-CsvField "a`r`nb") -ceq "`"a`r`nb`"")
Check 'csv: list is joined' ((ConvertTo-CsvField @('10.0.0.1', 'fe80::1')) -ceq '10.0.0.1; fe80::1')
Check 'csv: nothing is empty' ((ConvertTo-CsvField $null) -ceq '')
Check 'csv: time is UTC ISO 8601' ((ConvertTo-CsvField $stamp) -ceq '2021-03-04T05:06:07.1234567Z')
Check 'csv: 1601 is empty' ((ConvertTo-CsvField ([datetime]::FromFileTimeUtc(0))) -ceq '')
Check 'csv: NUL is dropped' ((ConvertTo-CsvField ('a' + [char]0 + 'b')) -ceq 'ab')
Check 'json: quote and backslash' ((ConvertTo-JsonText 'C:\a "b"') -ceq '"C:\\a \"b\""')
Check 'json: control and non-ASCII' ((ConvertTo-JsonText ("x`ty`n" + [char]0xE9 + [char]1)) -ceq '"x\ty\n\u00e9\u0001"')
Check 'long path gets the prefix' ((Get-LongPath ('C:\' + 'x' * 250)).StartsWith('\\?\C:\'))
Check 'short path is left alone' ((Get-LongPath 'C:\Windows') -ceq 'C:\Windows')

# --- the listing --------------------------------------------------------------
$listFile = [System.IO.Path]::Combine($script:Base, 'files.csv')
$res = Write-FileListing $script:Tree $listFile
$lines = [System.IO.File]::ReadAllLines($listFile, $script:Utf8)
Check 'listing: header is exact' ($lines[0] -ceq 'Path,Size,Created,Modified,Accessed')
$bytes = [System.IO.File]::ReadAllBytes($listFile)
Check 'listing: no byte order mark' ($bytes[0] -eq [byte][char]'P')
$rows = @(Import-Csv -LiteralPath $listFile -Encoding UTF8)
Check ('listing: one row per file ({0} of {1})' -f $rows.Count, $all.Count) ($rows.Count -eq $all.Count -and $res.Files -eq $all.Count)
$byPath = @{}
foreach ($r in $rows) { $byPath[$r.Path] = $r }
$missing = @($all | Where-Object { -not $byPath.ContainsKey($script:Tree + $_) })
Check ('listing: every file is there with its full path (missing {0})' -f $missing.Count) ($missing.Count -eq 0)
Check 'listing: folders are not rows' (-not $byPath.ContainsKey($script:Tree + 'Empty') -and -not $byPath.ContainsKey($script:Tree + 'Users\bob'))
Check 'listing: nothing through the junction' (@($rows | Where-Object { $_.Path -like '*\All Users\*' }).Count -eq 0)
Check 'listing: no \\?\ in paths' (@($rows | Where-Object { $_.Path.StartsWith('\\') }).Count -eq 0)
$timeForm = '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z$'
Check 'listing: times are ISO 8601 UTC' (@($rows | Where-Object { $_.Created -notmatch $timeForm -or $_.Modified -notmatch $timeForm -or $_.Accessed -notmatch $timeForm }).Count -eq 0)
$pf = $byPath[$script:Tree + 'Windows\Prefetch\CMD.EXE-0BD30981.pf']
Check 'listing: modified time is exact' ($null -ne $pf -and $pf.Modified -ceq '2021-03-04T05:06:07.1234567Z')
Check 'listing: size is exact' ($null -ne $pf -and [long]$pf.Size -eq (New-Object System.IO.FileInfo($script:Tree + 'Windows\Prefetch\CMD.EXE-0BD30981.pf')).Length)
Check 'listing: a comma in a name survives' ($byPath.ContainsKey($script:Tree + 'Users\alice\Documents\secret plan, v2.docx'))
Check 'listing: a path over 260 characters is there' ($byPath.ContainsKey($script:Tree + 'Users\alice\AppData\Roaming\Microsoft\Windows\Recent\' + $long + 'deep.lnk'))
Check 'listing: a name outside ASCII survives' ($byPath.ContainsKey($script:Tree + 'Users\alice\AppData\Roaming\Microsoft\Windows\Recent\' + $accent))

# --- what the listing leaves out -------------------------------------------------
Check 'listing: nothing failed in it' ($res.FilesFailed -eq 0 -and $res.Unreadable -eq 0 -and $res.Unknown -eq 0 -and $res.Cloud -eq 0)
if ($haveJunction) {
    Check 'reparse: a junction is a link' ((Get-ReparseKind (New-Object System.IO.DirectoryInfo($junction))) -ceq 'link')
    Check 'listing: the junction is counted and named' ($res.Links -eq 1 -and $res.FolderPaths.Count -eq 1 -and $res.FolderPaths[0].Path -ceq $junction)
    # A cloud folder cannot be made up here, so the junction stands in for one.
    $realKind = ${function:Get-ReparseKind}
    $list2 = [System.IO.Path]::Combine($script:Base, 'files2.csv')
    function Get-ReparseKind($Dir) { return 'other' }
    $r2 = Write-FileListing $script:Tree $list2
    Check 'listing: a cloud folder is entered' ($r2.Files -eq $all.Count + @($all | Where-Object { $_ -like 'ProgramData\*' }).Count -and $r2.Cloud -eq 0 -and $r2.FolderPaths.Count -eq 0)
    $r2 = Write-FileListing $script:Tree $list2 $true
    Check 'listing: -NoCloud leaves it out and counts it' ($r2.Files -eq $all.Count -and $r2.Cloud -eq 1 -and $r2.FolderPaths[0].Path -ceq $junction)
    function Get-ReparseKind($Dir) { return 'unknown' }
    $r2 = Write-FileListing $script:Tree $list2
    Check 'listing: a folder of unknown kind is left out and counted' ($r2.Files -eq $all.Count -and $r2.Unknown -eq 1)
    ${function:Get-ReparseKind} = $realKind
}
$r2 = Write-FileListing ($script:Tree + 'not there\') ([System.IO.Path]::Combine($script:Base, 'files3.csv'))
Check 'listing: a folder that cannot be read is counted and named' ($r2.Unreadable -eq 1 -and $r2.FolderPaths[0].Path -ceq ($script:Tree + 'not there\') -and $r2.FolderPaths[0].Reason -ne '')

# --- times of tasks, refusals and the output folder ---------------------------------
$localText = '2024-07-01T12:00:00'
$localUtc = (New-Object System.DateTime(2024, 7, 1, 12, 0, 0, [System.DateTimeKind]::Local)).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', $script:Inv)
Check 'tasks: a date with no zone is local, written as UTC' ((Format-TaskDate $localText) -ceq $localUtc)
Check 'tasks: a date with a zone is converted' ((Format-TaskDate '2024-07-01T12:00:00+02:00') -ceq '2024-07-01T10:00:00.0000000Z')
Check 'tasks: a date in UTC stays' ((Format-TaskDate '2024-07-01T12:00:00Z') -ceq '2024-07-01T12:00:00.0000000Z')
Check 'tasks: text that is not a date is kept' ((Format-TaskDate 'last spring') -ceq 'last spring' -and (Format-TaskDate '') -ceq '')
Check 'tasks: never run is empty' ((Format-TaskRun (New-Object System.DateTime(1999, 11, 30))) -ceq '' -and (Format-TaskRun $null) -ceq '')
Check 'tasks: a real run is kept' ((Format-TaskRun $stamp) -ceq '2021-03-04T05:06:07.1234567Z')
Check 'time: an odd old date is kept' ((Format-Utc (New-Object System.DateTime(1601, 6, 1, 0, 0, 0, [System.DateTimeKind]::Utc))) -ceq '1601-06-01T00:00:00.0000000Z')
Check 'refusal: antivirus errors are recognised' ((Test-Malware (New-Object System.ComponentModel.Win32Exception(225))) -and (Test-Malware (New-Object System.IO.IOException('x', -2147024670))))
Check 'refusal: a locked file is not one' (-not (Test-Malware (New-Object System.IO.IOException('x', -2147024864))) -and -not (Test-Malware $null))
$threw = $false
try { [void](Resolve-OutFolder 'HKLM:\SOFTWARE') } catch { $threw = $true }
Check 'out: a registry path is refused' $threw
Check 'out: a folder is accepted, brackets and all' ((Resolve-OutFolder ($script:Base + '\a [1]')) -ceq ($script:Base + '\a [1]'))

# --- copying, without secrets -------------------------------------------------
Start-TestCollection 'stage1' $false
$got = @{}
foreach ($f in $script:Files) { $got[$f.Path] = $f }
$expect = @($wanted | ForEach-Object { 'C/' + $_.Replace('\', '/') })
$notGot = @($expect | Where-Object { -not $got.ContainsKey($_) })
$extra = @($got.Keys | Where-Object { $expect -cnotcontains $_ })
Check ('copy: every wanted file was collected (missing {0})' -f $notGot.Count) ($notGot.Count -eq 0)
Check ('copy: nothing else was collected (extra {0}: {1})' -f $extra.Count, ($extra -join ' | ')) ($extra.Count -eq 0)
Check 'copy: SAM and SECURITY are left out by default' (-not $got.ContainsKey('C/Windows/System32/config/SAM') -and -not $got.ContainsKey('C/Windows/System32/config/SECURITY'))
Check 'copy: $R contents are never collected' (@($got.Keys | Where-Object { ($_ -split '/')[-1] -like '$R*' }).Count -eq 0)
Check ('copy: no errors ({0})' -f $script:Errors.Count) ($script:Errors.Count -eq 0)
$named = @($script:NotCollected | ForEach-Object { $_.Source } | Sort-Object)
$expectNamed = @($settings | ForEach-Object { $script:Tree + $_ } | Sort-Object)
Check ('settings: left out, and each one is named ({0})' -f $named.Count) (($named -join '|') -ceq ($expectNamed -join '|'))
Check 'settings: a note says how to get them' (@($script:Notes | Where-Object { $_ -like '*-IncludeToolSettings*' }).Count -eq 1)
$bad = 0
foreach ($rel in $wanted) {
    $f = $got['C/' + $rel.Replace('\', '/')]
    if ($null -eq $f) { $bad++; continue }
    $src = [System.IO.File]::ReadAllBytes('\\?\' + $script:Tree + $rel)
    $staged = [System.IO.File]::ReadAllBytes('\\?\' + $script:Stage + '\C\' + $rel)
    if ($f.Sha256 -cne (Get-Sha256Text $src) -or $f.Sha256 -cne (Get-Sha256Text $staged) -or $f.Size -ne $src.Length) { $bad++ }
    if ($f.Method -cne 'copy' -or $f.Source -cne ($script:Tree + $rel)) { $bad++ }
}
Check ('copy: size, SHA-256, method and source are right for every file (wrong {0})' -f $bad) ($bad -eq 0)
$f = $got['C/Windows/Prefetch/CMD.EXE-0BD30981.pf']
Check 'copy: modified time is recorded' ($null -ne $f -and $f.ModifiedUtc -ceq '2021-03-04T05:06:07.1234567Z')
Check 'copy: modified time is kept on the copy' ([System.IO.File]::GetLastWriteTimeUtc($script:Stage + '\C\Windows\Prefetch\CMD.EXE-0BD30981.pf') -eq $stamp)

# --- manifest and zip ---------------------------------------------------------
[System.IO.File]::WriteAllText($script:LiveDir + '\system.csv', "HostName`r`nTEST`r`n", $script:Utf8)
Register-LiveFile 'system.csv' 'made up'
Add-CollectionError 'a step' ('C:\some "quoted" path\' + $accent) "line one`r`nline two"
[void]$script:Notes.Add('a note')
$info = @{
    Host = 'TEST-HOST'; StartedUtc = '2026-01-02T03:04:05Z'; EndedUtc = '2026-01-02T03:05:06Z'; Elevated = $false
    Parameters = @{ out = 'C:\out "x"'; drive = 'C'; includeSecrets = $false; liveOnly = $false; noZip = $false; noListing = $true }
}
$script:Listing = $res
$manifestPath = $script:Stage + '\collection.json'
Write-Manifest $manifestPath $info
$text = [System.IO.File]::ReadAllText($manifestPath)
Check 'manifest: plain ASCII' ($text -cnotmatch '[^\x09\x0A\x0D\x20-\x7E]')
$m = $null
try { $m = $text | ConvertFrom-Json } catch { Write-Host ('  ' + (Get-ErrText $_)) }
Check 'manifest: is valid JSON' ($null -ne $m)
if ($null -ne $m) {
    Check 'manifest: tool, version, host' ($m.tool -ceq 'Collect-Trawl.ps1' -and $m.version -ceq $script:ToolVersion -and $m.host -ceq 'TEST-HOST')
    # ConvertFrom-Json in PowerShell 7 turns ISO times into dates, so compare as dates.
    Check 'manifest: start and end' (([datetime]$m.startedUtc).ToUniversalTime() -eq (New-Object System.DateTime(2026, 1, 2, 3, 4, 5, [System.DateTimeKind]::Utc)) -and $null -ne $m.endedUtc)
    Check 'manifest: elevated is a boolean' ($m.elevated -is [bool] -and $m.elevated -eq $false)
    Check 'manifest: parameters' ($m.parameters.out -ceq 'C:\out "x"' -and $m.parameters.noListing -eq $true -and $m.parameters.includeSecrets -eq $false)
    Check 'manifest: notes' (@($m.notes).Count -eq 2 -and @($m.notes)[1] -ceq 'a note')
    Check 'manifest: what was left out on purpose' (@($m.notCollected).Count -eq $settings.Count -and @($m.notCollected | Where-Object { $_.source -cnotlike ($script:Tree + '*') -or $_.reason -notlike '*-IncludeToolSettings*' }).Count -eq 0)
    Check 'manifest: no contents of what was left out' (-not $text.Contains('made-up file'))
    Check 'manifest: what the listing left out' ($m.listing.files -eq $all.Count -and $m.listing.foldersSkipped -eq [int]$haveJunction -and $m.listing.foldersSkippedBy.link -eq [int]$haveJunction -and $m.listing.filesFailed -eq 0 -and @($m.listing.filesFailedFirst).Count -eq 0)
    if ($haveJunction) { Check 'manifest: the skipped folder is named' (@($m.listing.foldersSkippedFirst)[0].path -ceq $junction) }
    Check 'manifest: every file is listed' (@($m.files).Count -eq $wanted.Count + 1)
    $one = @($m.files | Where-Object { $_.path -ceq ('C/Users/alice/AppData/Roaming/Microsoft/Windows/Recent/' + $accent) })
    Check 'manifest: a name outside ASCII round-trips' ($one.Count -eq 1 -and $one[0].source -ceq ($script:Tree + 'Users\alice\AppData\Roaming\Microsoft\Windows\Recent\' + $accent))
    Check 'manifest: file fields' ($one.Count -eq 1 -and $one[0].sha256 -cmatch '^[0-9a-f]{64}$' -and $one[0].method -ceq 'copy' -and $one[0].size -gt 0)
    $live = @($m.files | Where-Object { $_.path -ceq 'Live/system.csv' })
    Check 'manifest: live file is generated' ($live.Count -eq 1 -and $live[0].method -ceq 'generated')
    Check 'manifest: error round-trips' (@($m.errors).Count -eq 1 -and @($m.errors)[0].step -ceq 'a step' -and @($m.errors)[0].message -ceq "line one`r`nline two" -and @($m.errors)[0].target -ceq ('C:\some "quoted" path\' + $accent))
}

$zipPath = $script:Base + '\out.zip'
$count = Write-Zip $script:Stage $zipPath
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
try {
    $names = @($zip.Entries | ForEach-Object { $_.FullName })
    Check ('zip: one entry per file ({0})' -f $names.Count) ($names.Count -eq $wanted.Count + 2 -and $count -eq $names.Count)
    Check 'zip: collection.json is first' ($names[0] -ceq 'collection.json')
    Check 'zip: forward slashes only' (@($names | Where-Object { $_.Contains('\') -or $_.StartsWith('/') -or $_.Contains(':') }).Count -eq 0)
    Check 'zip: no folder entries' (@($names | Where-Object { $_.EndsWith('/') }).Count -eq 0)
    Check 'zip: has Live/ and C/' (($names -ccontains 'Live/system.csv') -and ($names -ccontains 'C/Windows/Prefetch/CMD.EXE-0BD30981.pf'))
    Check 'zip: has the $I record and not the $R' (($names -ccontains ('C/$Recycle.Bin/' + $sid + '/$IABC123.txt')) -and @($names | Where-Object { ($_ -split '/')[-1] -like '$R*' }).Count -eq 0)
    $bad = 0
    foreach ($e in $zip.Entries) {
        if ($e.FullName -ceq 'collection.json') { continue }
        $ms = New-Object System.IO.MemoryStream
        $s = $e.Open()
        try { $s.CopyTo($ms) } finally { $s.Dispose() }
        $want = @($script:Files | Where-Object { $_.Path -ceq $e.FullName })
        if ($want.Count -ne 1 -or $want[0].Sha256 -cne (Get-Sha256Text $ms.ToArray())) { $bad++ }
    }
    Check ('zip: every entry matches its SHA-256 in the manifest (wrong {0})' -f $bad) ($bad -eq 0)
    $e = $zip.GetEntry('C/Windows/Prefetch/CMD.EXE-0BD30981.pf')
    Check 'zip: modified time is kept, as UTC (to 2 seconds)' ($null -ne $e -and [math]::Abs(($e.LastWriteTime.DateTime - $stamp).TotalSeconds) -le 2)
} finally { $zip.Dispose() }

# --- a zip that cannot be finished ----------------------------------------------
$before = [System.IO.File]::ReadAllBytes($zipPath)
$threw = $false
try { [void](Write-Zip $script:Stage $zipPath) } catch { $threw = $true }
Check 'zip: one that is already there is an error and is left alone' ($threw -and (Get-Sha256Text $before) -ceq (Get-Sha256Text ([System.IO.File]::ReadAllBytes($zipPath))))
$zip2 = $script:Base + '\out2.zip'
$hold = New-Object System.IO.FileStream(($script:Stage + '\C\Windows\System32\sru\SRUDB.dat'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::None)
$threw = $false
try { [void](Write-Zip $script:Stage $zip2) } catch { $threw = $true } finally { $hold.Dispose() }
Check 'zip: an unfinished one is removed' ($threw -and -not [System.IO.File]::Exists($zip2))

# --- tables, and a file that was written but never recorded -------------------
$odd = 'text'.ToString      # a method, not a value: it must not stop the table being written
$tableRows = @(
    [pscustomobject]@{ Name = 'one, two'; When = $stamp; List = @('a', 'b'); Odd = $odd },
    [pscustomobject]@{ Name = $accent; When = $null; List = $null; Odd = 5 }
)
$threw = $false
try { Save-Table -File 'table.csv' -Columns ('Name', 'When', 'List', 'Missing', 'Odd') -Rows $tableRows -Source 'made up' } catch { $threw = $true }
$back = @()
if (-not $threw) { $back = @(Import-Csv -LiteralPath ($script:LiveDir + '\table.csv') -Encoding UTF8) }
Check 'table: an odd value does not stop it' (-not $threw -and $back.Count -eq 2)
Check 'table: values round-trip' ($back.Count -eq 2 -and $back[0].Name -ceq 'one, two' -and $back[0].When -ceq '2021-03-04T05:06:07.1234567Z' -and $back[0].List -ceq 'a; b' -and $back[1].Name -ceq $accent -and $back[1].When -ceq '' -and $back[1].Odd -ceq '5')
Check 'table: it is recorded' (@($script:Files | Where-Object { $_.Path -ceq 'Live/table.csv' }).Count -eq 1)
Save-Table -File 'empty.csv' -Columns ('A', 'B') -Rows $null -Source 'made up'
Check 'table: an empty table is a header and nothing else' ([System.IO.File]::ReadAllText($script:LiveDir + '\empty.csv') -ceq "A,B`r`n")
$stray = $script:LiveDir + '\stray.csv'
[System.IO.File]::WriteAllText($stray, 'x')
$filesBefore = $script:Files.Count
$errorsBefore = $script:Errors.Count
Remove-Unrecorded
Check 'unrecorded: a file that was never recorded is removed and reported' (-not [System.IO.File]::Exists($stray) -and $script:Errors.Count -eq $errorsBefore + 1 -and $script:Errors[$script:Errors.Count - 1].Target -ceq 'Live/stray.csv')
$left = @([System.IO.Directory]::GetFiles('\\?\' + $script:Stage, '*', [System.IO.SearchOption]::AllDirectories)).Count
Check ('unrecorded: every recorded file is left alone ({0})' -f $left) ($script:Files.Count -eq $filesBefore -and $left -eq $filesBefore + 1)

# --- copying, with secrets ----------------------------------------------------
Start-TestCollection 'stage2' $true
$got = @{}
foreach ($f in $script:Files) { $got[$f.Path] = $f }
Check 'secrets: SAM and SECURITY are collected when asked for' ($got.ContainsKey('C/Windows/System32/config/SAM') -and $got.ContainsKey('C/Windows/System32/config/SECURITY'))
Check 'secrets: nothing else changes' ($script:Files.Count -eq $wanted.Count + 2 -and $script:Errors.Count -eq 0)

# --- copying, with tool settings ------------------------------------------------
Start-TestCollection 'stage2b' $false $true
$got = @{}
foreach ($f in $script:Files) { $got[$f.Path] = $f }
Check 'settings: every one is collected when asked for, the hidden one too' (@($settings | Where-Object { -not $got.ContainsKey('C/' + $_.Replace('\', '/')) }).Count -eq 0)
Check 'settings: nothing else changes' ($script:Files.Count -eq $wanted.Count + $settings.Count -and $script:Errors.Count -eq 0 -and $script:NotCollected.Count -eq 0)

# --- a file that cannot be opened, and one that is in use ---------------------
$lockA = New-Object System.IO.FileStream(($script:Tree + 'Windows\System32\sru\SRUDB.dat'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
$lockB = New-Object System.IO.FileStream(($script:Tree + 'Windows\System32\winevt\Logs\Security.evtx'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
try { Start-TestCollection 'stage3' $false } finally { $lockA.Dispose(); $lockB.Dispose() }
$got = @{}
foreach ($f in $script:Files) { $got[$f.Path] = $f }
Check 'locked: the locked file is not in the collection' (-not $got.ContainsKey('C/Windows/System32/sru/SRUDB.dat'))
Check 'locked: no partial copy is left behind' (-not [System.IO.File]::Exists($script:Stage + '\C\Windows\System32\sru\SRUDB.dat'))
Check 'locked: it is in the errors, saying what is needed' ($script:Errors.Count -eq 1 -and $script:Errors[0].Target -ceq ($script:Tree + 'Windows\System32\sru\SRUDB.dat') -and $script:Errors[0].Message -like '*administrator*')
Check 'locked: a file open for writing elsewhere is still copied' ($got.ContainsKey('C/Windows/System32/winevt/Logs/Security.evtx'))
Check 'locked: everything else is still collected' ($script:Files.Count -eq $wanted.Count - 1)

# --- a hive and logs that come from shadow copies (esentutl is stood in for) ------
$realLocked = ${function:Copy-LockedFile}
function Copy-LockedFile([string]$Source, [string]$Dest, [string]$RegKey) {
    [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($Dest))
    [System.IO.File]::WriteAllText($Dest, 'made up')
    return @{ Method = 'esentutl-vss'; Tried = @() }
}
Reset-Collection
$script:Stage = [System.IO.Path]::Combine($script:Base, 'stage3b')
$lockA = New-Object System.IO.FileStream(($script:Tree + 'Windows\System32\config\SYSTEM'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
$script:Elevated = $true
try { Save-Hive -Rel 'Windows\System32\config\SOFTWARE'; $quietNotes = $script:Notes.Count; Save-Hive -Rel 'Windows\System32\config\SYSTEM'; Save-Hive -Rel 'Windows\System32\config\SYSTEM' }
finally { $script:Elevated = $false; $lockA.Dispose() }
$hiveNotes = @($script:Notes)
# The browser's history and the server's access log, while something has them open.
Reset-Collection
$script:Stage = [System.IO.Path]::Combine($script:Base, 'stage3c')
$lockA = New-Object System.IO.FileStream(($script:Tree + 'Users\alice\AppData\Local\Google\Chrome\User Data\Default\History'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
$lockB = New-Object System.IO.FileStream(($script:Tree + 'Windows\System32\LogFiles\Sum\Current.mdb'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
$script:Elevated = $true
try { Save-Patterns -Locked -Patterns @('Users\*\AppData\Local\Google\Chrome\User Data\*\History', 'Windows\System32\LogFiles\Sum\*.mdb') }
finally { $script:Elevated = $false; $lockA.Dispose(); $lockB.Dispose(); ${function:Copy-LockedFile} = $realLocked }
$byMethod = @($script:Files | Where-Object { $_.Method -ceq 'esentutl-vss' } | ForEach-Object { $_.Path } | Sort-Object)
Check 'locked: open history and access logs go through the shadow copy' ($script:Files.Count -eq 4 -and ($byMethod -join '|') -ceq 'C/Users/alice/AppData/Local/Google/Chrome/User Data/Default/History|C/Windows/System32/LogFiles/Sum/Current.mdb')
Check 'hives: the note about shadow copies is there once, and only when one was used' ($quietNotes -eq 0 -and $hiveNotes.Count -eq 1 -and $hiveNotes[0] -like '*own shadow copy*')

# --- things that are missing ---------------------------------------------------
[System.IO.Directory]::Delete($script:Tree + 'Windows\Prefetch', $true)
[System.IO.File]::Delete($script:Tree + 'Windows\System32\config\SOFTWARE')
Start-TestCollection 'stage4' $false
$targets = @($script:Errors | ForEach-Object { $_.Target })
Check 'missing: a missing folder and a missing hive are reported, and nothing else' ($script:Errors.Count -eq 2 -and ($targets -ccontains ($script:Tree + 'Windows\Prefetch')) -and ($targets -ccontains ($script:Tree + 'Windows\System32\config\SOFTWARE')))
Check 'missing: the rest is still collected' ($script:Files.Count -eq $wanted.Count - 3)

# --- a machine with more on it: web servers, other browsers, strange places ---------
$script:Tree = $script:Base + '\tree2\'
$recent = [System.DateTime]::UtcNow.AddDays(-2)
$old = [System.DateTime]::UtcNow.AddDays(-400)
New-TestFile 'Windows\System32\inetsrv\config\applicationHost.config' '<configuration><system.applicationHost><sites><site name="shop" id="7"><application path="/"><virtualDirectory path="/" physicalPath="C:\sites\shop" /></application><logFile directory="C:\weblogs" /></site></sites></system.applicationHost></configuration>'
New-TestFile 'xampp\apache\conf\httpd.conf' "ServerRoot `"C:/xampp/apache`"`r`nCustomLog `"D:/nowhere/access.log`" common`r`nErrorLog `"logs/error.log`"`r`n"
$more = @(
    'weblogs\W3SVC7\u_ex261201.log',
    'xampp\apache\logs\access.log',
    'Users\alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\History',
    'Users\alice\AppData\Roaming\Opera Software\Opera Stable\History',
    'Users\alice\AppData\Local\Vivaldi\User Data\Default\Bookmarks',
    'Program Files\ScreenConnect\App_Data\Session.db',
    'ProgramData\TightVNC\Server\Logs\tvnserver.log',
    'Users\Public\notes.ps1',
    'ProgramData\readme.txt'
)
$leave = @(
    'weblogs\W3SVC7\u_ex200101.log',                       # too old
    'Users\Public\my passwords.txt',                       # the name says what it holds
    'Users\Public\report.docx',                            # a document
    'Users\alice\AppData\Local\Temp\tool.exe',             # a program
    'Users\alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data',
    'Users\alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Network\Cookies',
    'Users\alice\AppData\Local\Microsoft\Terminal Server Client\Cache\bcache24.bmc'
)
foreach ($rel in ($more + $leave)) { New-TestFile $rel ('made up: ' + $rel); [System.IO.File]::SetLastWriteTimeUtc($script:Tree + $rel, $recent) }
[System.IO.File]::SetLastWriteTimeUtc($script:Tree + 'weblogs\W3SVC7\u_ex200101.log', $old)
New-TestFile 'sites\shop\index.aspx' 'made up'
New-TestFile 'sites\shop\picture.png' 'made up'

Start-TestCollection 'stage5' $false
$got = @{}
foreach ($f in $script:Files) { $got[$f.Path] = $f }
$notGot = @($more | Where-Object { -not $got.ContainsKey('C/' + $_.Replace('\', '/')) })
Check ('more: web logs, other browsers, remote tools and strange files are taken (missing: {0})' -f ($notGot -join ' | ')) ($notGot.Count -eq 0)
$taken = @($leave | Where-Object { $got.ContainsKey('C/' + $_.Replace('\', '/')) })
Check ('more: old logs, secrets, documents, programs and passwords are not ({0})' -f ($taken -join ' | ')) ($taken.Count -eq 0)
Check 'more: the settings of the web servers are read and not taken' (-not $got.ContainsKey('C/Windows/System32/inetsrv/config/applicationHost.config') -and -not $got.ContainsKey('C/xampp/apache/conf/httpd.conf'))
Check 'more: the pages of a site with code in them are listed' ($got.ContainsKey('Live/web_pages.csv') -and @(Import-Csv -LiteralPath ($script:LiveDir + '\web_pages.csv') | ForEach-Object { $_.Path }) -join '|' -like '*\sites\shop\index.aspx')
$said = @{}
foreach ($x in $script:NotCollected) { $said[$x.Source.Replace($script:Tree, '').Replace('C:\', '')] = $x.Reason }
Check 'more: a name that says password is named and not opened' ($said.ContainsKey('Users\Public\my passwords.txt'))
Check 'more: the pictures of other screens are named, with the switch' ([string]$said['Users\alice\AppData\Local\Microsoft\Terminal Server Client\Cache\bcache24.bmc'] -like '*-IncludeScreens*')
Check 'more: an old log is named, with the switch' ([string]$said['weblogs\W3SVC7\u_ex200101.log'] -like '*-WebDays*')

$looked = @(Get-Looked)
$byId = @{}
foreach ($l in $looked) { $byId[$l.Id] = $l }
$items = @(foreach ($g in (Get-Catalogue)) { foreach ($i in $g.items) { $i } })
Check 'looked: one line for every item of the catalogue' ($looked.Count -eq $items.Count -and $byId.Count -eq $items.Count)
Check 'looked: what was found is counted' ($byId['chromium-history'].Copied -eq 2 -and $byId['iis-logs'].Copied -eq 1 -and $byId['iis-logs'].Bytes -gt 0 -and $byId['anydesk'].Found -eq 0)
Check 'looked: what was left out says why' ($byId['mft'].Skipped -like 'only trawl-collect*' -and $byId['registry-secrets'].Skipped -like '*-IncludeSecrets' -and $byId['saved-rdp'].Skipped -like '*-IncludeToolSettings')
Check 'looked: the bytes add up to the files taken' (($looked | Where-Object { $byId[$_.Id].Bytes -gt 0 } | ForEach-Object { $_.Bytes } | Measure-Object -Sum).Sum -eq (($script:Files | ForEach-Object { $_.Size } | Measure-Object -Sum).Sum))
$summary = @(Get-Summary $looked)
Check 'summary: a line for every group' ($summary.Count -ge @(Get-Catalogue).Count -and ($summary -join "`n") -like '*Web servers*')

$script:SkipStrange = $true
Start-TestCollection 'stage6' $false
Check 'strange: -NoStrange leaves them, and says so' (@($script:Files | Where-Object { $_.Path -like 'C/Users/Public/*' }).Count -eq 0 -and @(Get-Looked | Where-Object { $_.Id -eq 'strange-files' })[0].Skipped -ceq '-NoStrange')
$script:SkipStrange = $false

# --- the list, and the live files -------------------------------------------------
$text = (Write-Catalogue 6>&1 | ForEach-Object { [string]$_ }) -join "`n"
$absent = @($items | Where-Object { -not $text.Contains($_.name) })
Check ('list: every item is there (missing {0})' -f $absent.Count) ($absent.Count -eq 0)
$source = [System.IO.File]::ReadAllText([System.IO.Path]::Combine((Split-Path -Parent $here), 'Collect-Trawl.ps1'))
$known = @{}
foreach ($i in $items) { foreach ($w in $i.where) { if ($w.StartsWith('Live\')) { $known[$w.Substring(5)] = $true } } }
$made = @([regex]::Matches($source, '(?:Save-Table -File |Save-Text |Register-LiveFile )''([a-z_]+\.(?:csv|txt))''') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
$unlisted = @($made | Where-Object { -not $known.ContainsKey($_) })
$unmade = @($known.Keys | Where-Object { $made -notcontains $_ })
Check ('list: it has every live file the script writes, and no other ({0} | {1})' -f ($unlisted -join ', '), ($unmade -join ', ')) ($made.Count -gt 20 -and $unlisted.Count -eq 0 -and $unmade.Count -eq 0)

# --- what is still set to run: the same cases as the program's tests -------------------
# Commands an antivirus would react to are put together here, so that no file holds one.
$filling = @{
    '{window}' = '-w' + 'indowstyle hid' + 'den'; '{encoded}' = '-e' + 'nc ' + ('SQBFAFgA' * 6); '{word}' = 'hunter' + '2'; '{delete}' = 'r' + 'd /s /q'
    '{fetch}' = '(New-Object Net.Web' + 'Client).Down' + 'loadStr' + 'ing(''http://a.example/x'')'
}
function Expand-Case([string]$Text) { foreach ($k in $filling.Keys) { $Text = $Text.Replace($k, $filling[$k]) }; return $Text }
function New-CaseEntry($Case, [datetime]$At) {
    $e = New-Entry @{ Kind = [string]$Case.kind; Name = [string]$Case.entry; Runs = (Expand-Case ([string]$Case.runs)); Where = [string]$Case.where; Value = [string]$Case.value }
    foreach ($k in 'Program', 'Target', 'Exists', 'Signed') { $e[$k] = [string]$Case.$k }
    $e.SetUp = $At.AddDays(-[int]$Case.days)
    $e.Off = [bool]$Case.off
    $e.Hidden = [bool]$Case.hidden
    foreach ($s in @($Case.given)) { if ($s) { Add-Sign $e $s } }
    return $e
}
$cases = [System.IO.File]::ReadAllText([System.IO.Path]::Combine((Split-Path -Parent $here), 'testdata\persist-cases.json')) | ConvertFrom-Json
$madeUpNow = New-Object System.DateTime(2026, 5, 1, 12, 0, 0, [System.DateTimeKind]::Utc)
foreach ($c in $cases.judge) {
    $e = New-CaseEntry $c $madeUpNow
    $since = $madeUpNow.AddYears(-3)
    if ($c.installed) { $since = $madeUpNow.AddDays(-[int]$c.installed) }
    Set-Rank $e $madeUpNow $since
    $want = @(@($c.signs) + @($c.alsoSigns) | Where-Object { $_ } | Sort-Object)
    Check ('persist: {0}: {1}, {2}' -f $c.name, $e.Rank, (@($e.Signs) -join ' ')) ($e.Rank -ceq $c.rank -and (@($e.Signs | Sort-Object) -join ' ') -ceq ($want -join ' '))
}
foreach ($c in $cases.hide) { $is = Hide-Secret (Expand-Case $c[0]); Check ('persist: hidden: ' + $is) ($is -ceq $c[1]) }
foreach ($c in $cases.off) { $is = Get-TurnOff (New-CaseEntry $c[0] $madeUpNow); Check ('persist: how to turn off: ' + $is) ($is -ceq $c[1]) }
foreach ($c in $cases.split) { $two = @(Split-Program $c[0]); Check ('persist: divided: ' + $c[0]) ($two[0] -ceq $c[1] -and $two[1] -ceq $c[2]) }
Check 'persist: a name cannot send codes to the console' ((Format-Plain ('a' + [char]27 + '[2J' + [char]0x202E + "b`r`nc")) -ceq 'a[2Jb  c')

# The list and the table, from made-up entries.
$r = Get-PersistRules
$some = New-Object System.Collections.ArrayList
foreach ($c in $cases.judge) { [void]$some.Add((New-CaseEntry $c $madeUpNow)) }
$app = New-Entry @{ Kind = 'service'; Name = 'AnyDesk'; Runs = 'x'; Program = 'C:\Program Files\AnyDesk\AnyDesk.exe'; Exists = 'yes'; Signed = 'yes'; Part = 'AnyDesk' }
[void]$some.Add($app)
$ranked = @(Get-Ranked $some $madeUpNow $madeUpNow.AddYears(-3))
Check 'persist: a part of a remote access program is said once, under the program' ($app.Rank -ceq 'ordinary' -and $app.Why -like '*AnyDesk*')
$ranks = @($ranked | ForEach-Object { $_.Rank })
Check 'persist: what to look at first comes first' (($ranks -join ' ') -match '^(first ?)+(look ?)+(ordinary ?)+$')
$screen = @(Get-ScreenList $ranked @('services (3)') @('tasks') $madeUpNow)
$joined = (($screen -join ' ') -replace '\s+', ' ')
Check ('persist: at most {0} items on the screen' -f $r.Show) (@($screen | Where-Object { $_ -match '^[ \d]\d\. ' }).Count -eq $r.Show -and $joined.Contains('more, in Live/persistence.csv'))
Check 'persist: the advice, what was looked at and what could not be read are there' ($joined.Contains('keep the zip first') -and $joined.Contains('Looked at: services (3).') -and $joined.Contains('Could not be read: tasks.'))
$none = ((Get-ScreenList @() @('services (3)') @() $madeUpNow) -join ' ') -replace '\s+', ' '
Check 'persist: when nothing stands out it says so, and not that the machine is clean' ($none.Contains($r.words.none) -and $none -notmatch '\bclean\b')
$columns = ($script:PersistColumns -join ',')
Check 'persist: the columns are the ones the website reads' ($columns -ceq 'Rank,Kind,Name,Runs,Where,Account,SetUpUtc,Signed,Running,Why,TurnOff')
# Nothing in the check may change the machine.
$from = $source.IndexOf('# What is still set to run' + $(if ($source.Contains("`r`n")) { "`r`n" } else { "`n" }) + '# ---')
$part = $source.Substring($from, $source.IndexOf('# collection.json and the zip', $from) - $from)
$changes = @([regex]::Matches($part, '(?i)\b(?:Set-(?:Service|ItemProperty|Item|MpPreference|Content|Acl)|Remove-[A-Z]\w+|Stop-\w+|Disable-\w+|Start-Process|New-(?:Service|ItemProperty|Item)|Invoke-Expression|SetValue|DeleteSubKey|DeleteValue|CreateSubKey|Unregister-\w+|WriteAll\w+)\b') | ForEach-Object { $_.Value })
Check ('persist: nothing in the check changes anything ({0})' -f ($changes -join ', ')) ($from -gt 0 -and $changes.Count -eq 0)

# --- the whole run, with stand-ins for the parts that collect or zip ----------------
$realLive = ${function:Invoke-LiveCollection}
$realZip = ${function:Write-Zip}
function Invoke-LiveCollection { Save-Text 'made-up.txt' 'made up' 'made up' }
$script:LiveOnly = $true
$script:Quiet = $true
function Get-Still { return @{ List = $ranked; Looked = @('services (3)'); Away = @(); Screen = @(Get-ScreenList $ranked @('services (3)') @() $madeUpNow) } }     # not this machine
$script:Out = $script:Base + '\run1'
$code = @(Invoke-Main)
Check 'run: a good run returns 0 and leaves only the zip' ($code[$code.Count - 1] -eq 0 -and [System.IO.Directory]::GetFiles($script:Out, '*.zip').Count -eq 1 -and [System.IO.Directory]::GetDirectories($script:Out).Count -eq 0)
$beside = @([System.IO.Directory]::GetFiles($script:Out, '*-still-running.txt'))
$zipName = [System.IO.Path]::GetFileNameWithoutExtension([System.IO.Directory]::GetFiles($script:Out, '*.zip')[0])
Check 'run: the list of what is still set to run is beside the zip, named like it' ($beside.Count -eq 1 -and [System.IO.Path]::GetFileName($beside[0]) -ceq ($zipName + '-still-running.txt') -and [System.IO.File]::ReadAllText($beside[0]).Contains('Look at first'))
$zip = [System.IO.Compression.ZipFile]::OpenRead([System.IO.Directory]::GetFiles($script:Out, '*.zip')[0])
try {
    $reader = New-Object System.IO.StreamReader($zip.GetEntry('Live/persistence.csv').Open())
    try { $table = @($reader.ReadToEnd() | ConvertFrom-Csv) } finally { $reader.Dispose() }
} finally { $zip.Dispose() }
Check 'run: the table in the zip has every entry, the ordinary ones too' ($table.Count -eq $ranked.Count -and $table[0].Rank -ceq 'first' -and $table[$table.Count - 1].Rank -ceq 'ordinary' -and $table[0].TurnOff -ne '')
$script:NoPersist = $true
$script:Out = $script:Base + '\run1b'
$code = @(Invoke-Main)
Check 'run: -NoPersist leaves the list out' ($code[$code.Count - 1] -eq 0 -and [System.IO.Directory]::GetFiles($script:Out).Count -eq 1)
function Write-Zip([string]$Folder, [string]$ZipPath) { throw 'made-up failure' }
$script:Out = $script:Base + '\run2'
$code = @(Invoke-Main 3>$null)
Check 'run: a failed zip returns 1 and keeps the folder' ($code[$code.Count - 1] -eq 1 -and [System.IO.Directory]::GetDirectories($script:Out).Count -eq 1)
$script:Out = 'HKLM:\SOFTWARE'
$code = @(Invoke-Main)
Check 'run: an output path that is not a folder returns 1' ($code[$code.Count - 1] -eq 1)
${function:Invoke-LiveCollection} = $realLive
${function:Write-Zip} = $realZip

# --- tidy up -------------------------------------------------------------------
if ($haveJunction) { try { [System.IO.Directory]::Delete($junction, $false) } catch { } }
try { Remove-Folder $script:Base } catch { Write-Host ('note: could not remove ' + $script:Base + ': ' + (Get-ErrText $_)) }

Write-Host ('{0} passed, {1} failed' -f $script:Passed, $script:Failed)
if ($script:Failed -gt 0) { exit 1 }
exit 0
