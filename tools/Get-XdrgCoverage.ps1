<#
.SYNOPSIS
    Shows which xdrg requirements have a test in this pack, which rely on a built-in
    Maester test (SeeAlso) and which are still gaps. Needs no tenant connection.
.EXAMPLE
    ./tools/Get-XdrgCoverage.ps1 | Format-Table -AutoSize
#>
[CmdletBinding()]
param(
    # Root of the pack (defaults to the folder above this script).
    [string] $Path = (Join-Path $PSScriptRoot '..')
)

$framework = Get-Content (Join-Path $Path 'frameworks/xdrg.json') -Raw | ConvertFrom-Json
$testsByReq = @{}

Get-ChildItem -Path $Path -Recurse -Filter 'Test.*.ps1' | ForEach-Object {
    $content = Get-Content $_.FullName -Raw
    $id = [regex]::Match($content, "Id\s*=\s*'([^']+)'").Groups[1].Value
    foreach ($m in [regex]::Matches($content, "xdrg:([A-Za-z0-9-]+)")) {
        $req = $m.Groups[1].Value
        if (-not $testsByReq.ContainsKey($req)) { $testsByReq[$req] = [System.Collections.Generic.List[string]]::new() }
        if ($id -notin $testsByReq[$req]) { $testsByReq[$req].Add($id) }
    }
}

$builtIn = @{}
if (Get-Command Get-MtTest -ErrorAction SilentlyContinue) {
    try { Get-MtTest | ForEach-Object { $builtIn[$_.Id] = $true } } catch { Write-Verbose "Get-MtTest failed: $_" }
}

foreach ($r in $framework.Requirements) {
    $own  = if ($testsByReq.ContainsKey($r.Id)) { $testsByReq[$r.Id] -join ', ' } else { '' }
    $see  = @($r.SeeAlso) | Where-Object { $_ }
    $seeText = ($see | ForEach-Object { if ($builtIn.Count -and -not $builtIn.ContainsKey($_)) { "$_ (not found)" } else { $_ } }) -join ', '
    [pscustomobject]@{
        Requirement = $r.Id
        Pillar      = $r.Pillar
        Summary     = $r.Summary
        PackTests   = $own
        BuiltIn     = $seeText
        Status      = if ($own) { 'Covered' } elseif ($see) { 'Built-in only' } else { 'Gap' }
    }
}
