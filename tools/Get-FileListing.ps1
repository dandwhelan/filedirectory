<#
.SYNOPSIS
  Lists every file under a folder to a CSV. Names, sizes and dates only.
.DESCRIPTION
  Read-only: it does not open, change or copy any file. Works on Windows
  PowerShell 5.1 and runs at low priority. Folders it cannot read, and links to
  other folders, are noted in <OutFile>.skipped.txt so gaps are visible.
.EXAMPLE
  .\Get-FileListing.ps1 -Path D:\Share -OutFile C:\Temp\listing.csv
#>
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][string]$OutFile
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutFile) { throw "$OutFile already exists. Choose a new name." }
try { (Get-Process -Id $PID).PriorityClass = 'BelowNormal' } catch { }

$root = (Resolve-Path -LiteralPath $Path).ProviderPath
$utf8 = New-Object System.Text.UTF8Encoding($true)
$out = New-Object System.IO.StreamWriter($OutFile, $false, $utf8)
$skip = New-Object System.IO.StreamWriter("$OutFile.skipped.txt", $false, $utf8)
$todo = New-Object 'System.Collections.Generic.Stack[string]'
$todo.Push($root)
$files = 0; $skipped = 0
try {
    $out.WriteLine('FullName,Length,LastWriteTimeUtc')
    while ($todo.Count) {
        $dir = $todo.Pop()
        try {
            foreach ($item in (New-Object System.IO.DirectoryInfo($dir)).EnumerateFileSystemInfos()) {
                if ($item.Attributes -band [System.IO.FileAttributes]::Directory) {
                    # Links are not followed, so nothing is listed twice or in a loop.
                    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                        $skip.WriteLine("link`t$($item.FullName)"); $skipped++
                    } else { $todo.Push($item.FullName) }
                } else {
                    $name = $item.FullName.Replace('"', '""')
                    $out.WriteLine(('"{0}",{1},{2:yyyy-MM-dd HH:mm:ss}' -f $name, $item.Length, $item.LastWriteTimeUtc))
                    $files++
                }
            }
        } catch {
            $skip.WriteLine("error`t$dir`t$($_.Exception.Message)"); $skipped++
        }
    }
} finally { $out.Close(); $skip.Close() }
"Listed $files files. Skipped $skipped folders (see $OutFile.skipped.txt)."
