# Finish removing this packaged panel after Windows releases the running images.
# No installation path, wildcard, command or workload path is accepted as input.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][int]$PanelPid,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$PackageHash
)
$ErrorActionPreference = 'Stop'
$root = [IO.DirectoryInfo]::new($PSScriptRoot).Parent
if ($root.Name -notmatch '^[a-f0-9]{40}$' -or $root.Parent.Name -ne 'releases') {
    throw 'Not a packaged release'
}
$panel = [Diagnostics.Process]::GetProcessById($PanelPid)
if ($panel.MainModule.FileName -ne [IO.Path]::Combine($root.FullName, 'spearmint.exe')) {
    throw 'Unexpected panel process'
}
$null = $panel.Handle
$manifest = [IO.Path]::Combine($root.FullName, 'checksums.json')
$report = [IO.Path]::Combine($root.Parent.FullName, "$($root.Name).retirement-$PanelPid.json")

function Assert-ReleaseFile([string]$path, [string]$digest) {
    $entry = [IO.FileInfo]::new($path)
    if (!$entry.Exists -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected file entry'
    }
    $parent = $entry.Directory
    while ($parent.FullName -ne $root.Parent.FullName) {
        if (!$parent.Exists -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected directory entry'
        }
        $parent = $parent.Parent
    }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $digest) {
        throw 'Release file changed'
    }
}

Assert-ReleaseFile $manifest $PackageHash
$entries = [IO.File]::ReadAllText($manifest) | ConvertFrom-Json
if (!$entries.'spearmint.exe' -or !$entries.'deployment/finish-retirement.ps1') {
    throw 'Missing release entries'
}
[Console]::WriteLine('ready')
if ([Console]::ReadLine() -ne 'unregistered') { exit 1 }
$result = 'incomplete'
try {
    if (!$panel.WaitForExit(60000)) { throw 'Panel is still running' }
    $lock = [IO.File]::Open([IO.Path]::Combine($root.Parent.Parent.FullName, 'install.lock'),
                            [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    Assert-ReleaseFile $manifest $PackageHash
    $files = [ordered]@{}
    $dirs = @{}
    foreach ($entry in $entries.PSObject.Properties) {
        $name = $entry.Name
        if ($name -notmatch '^(?:spearmint\.exe|build-manifest\.json|LICENSE|DEPLOYMENT(?:\.en)?\.md|(?:_internal|web|deployment|LICENSES)/.+)$' -or
            $name -match '[\\:*?"<>|\x00-\x1f]|(?:[. ]|/)(?:/|$)' -or $entry.Value -notmatch '^[a-f0-9]{64}$') {
            throw 'Unexpected package entry'
        }
        $path = [IO.Path]::GetFullPath([IO.Path]::Combine($root.FullName, $name))
        if (!$path.StartsWith($root.FullName + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Entry outside release'
        }
        Assert-ReleaseFile $path $entry.Value
        $files.Add($path, $entry.Value)
        $parent = [IO.FileInfo]::new($path).Directory
        while ($parent.FullName -ne $root.Parent.FullName) {
            $dirs[$parent.FullName] = $true
            $parent = $parent.Parent
        }
    }
    $files.Add($manifest, $PackageHash)
    foreach ($path in $files.Keys) {
        Assert-ReleaseFile $path $files[$path]
        Remove-Item -LiteralPath $path -ErrorAction Stop
    }
    foreach ($dir in ($dirs.Keys | Sort-Object Length -Descending)) {
        # Non-recursive. A new file must never be removed with its parent.
        [IO.Directory]::Delete($dir, $false)
    }
    $result = 'removed'
} finally {
    if ($lock) { $lock.Dispose() }
    $receipt = [IO.File]::Open($report, [IO.FileMode]::CreateNew)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes((@{installation=$result; package=$PackageHash} | ConvertTo-Json))
        $receipt.Write($bytes, 0, $bytes.Length)
        $receipt.Flush($true)
    } finally { $receipt.Dispose() }
}
