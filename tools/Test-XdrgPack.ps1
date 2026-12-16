<#
.SYNOPSIS
Run the pack's offline validation checks and save machine-readable CI evidence.
.NOTES
Requires PowerShell 7, Maester 3.x, PSScriptAnalyzer and Pester 5.7.1. No tenant permissions.
#>
[CmdletBinding()]
param(
    [ValidateSet('All', 'Parse', 'Analyzer', 'Discovery', 'Contract', 'Unit')]
    [string] $Check = 'All',
    [string] $Path = (Join-Path $PSScriptRoot '..'),
    [string] $OutputFolder = (Join-Path $PSScriptRoot '..\test-results')
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Path).Path
$null = New-Item -ItemType Directory -Path $OutputFolder -Force
$checks = if ($Check -eq 'All') { @('Parse', 'Analyzer', 'Discovery', 'Contract', 'Unit') } else { @($Check) }
$names = @{
    Parse     = 'PowerShell parsing'
    Analyzer  = 'PSScriptAnalyzer'
    Discovery = 'Maester discovery'
    Contract  = 'Pester contract tests'
    Unit      = 'Pester unit tests'
}
$results = foreach ($item in $checks) {
    $record = [ordered]@{ Name = $names[$item]; Result = 'Passed'; TotalCount = 0; FailedCount = 0; Errors = @(); Files = @() }
    try {
        # Load the tested Pester version before analyzer/Maester command discovery can autoload a newer assembly.
        if ($item -ne 'Parse') { Import-Module Pester -RequiredVersion 5.7.1 -ErrorAction Stop }
        switch ($item) {
            'Parse' {
                $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.ps1')
                $record.TotalCount = $files.Count
                foreach ($file in $files) {
                    $tokens = $null
                    $parseErrors = $null
                    $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
                    foreach ($parseError in $parseErrors) {
                        $record.FailedCount++
                        $record.Files += $file.FullName.Substring($root.Length + 1)
                        $record.Errors += "$($file.Name):$($parseError.Extent.StartLineNumber): $($parseError.Message)"
                    }
                }
            }
            'Analyzer' {
                Import-Module PSScriptAnalyzer -ErrorAction Stop
                $findings = @(Invoke-ScriptAnalyzer -Path $root -Recurse -Severity Error, Warning)
                $record.TotalCount = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.ps1').Count
                $record.FailedCount = $findings.Count
                $record.Files = @($findings.ScriptPath | Sort-Object -Unique)
                $record.Errors = @($findings | ForEach-Object { "$($_.ScriptName):$($_.Line): $($_.RuleName): $($_.Message)" })
            }
            'Discovery' {
                Import-Module Maester -MinimumVersion 3.0.0 -ErrorAction Stop
                $inventory = @(Get-MtTest -Path $root -ErrorAction Stop)
                $record.TotalCount = $inventory.Count
                $invalid = @($inventory | Where-Object { -not $_.IsValid })
                $record.FailedCount = $invalid.Count
                $record.Files = @($invalid.File)
                $record.Errors = @($invalid | ForEach-Object { "$($_.Id): $($_.Errors -join '; ')" })
                if ($inventory.Count -ne 24) { $record.FailedCount++; $record.Errors += "Expected 24 tests; discovered $($inventory.Count)." }
            }
            { $_ -in 'Contract', 'Unit' } {
                $config = New-PesterConfiguration
                $config.Run.Path = if ($item -eq 'Contract') { Join-Path $root 'tests\Contract.Tests.ps1' } else { Join-Path $root 'tests\Unit' }
                $config.Run.PassThru = $true
                $config.Output.Verbosity = 'Detailed'
                $config.TestResult.Enabled = $true
                $config.TestResult.OutputFormat = 'NUnitXml'
                $config.TestResult.OutputPath = Join-Path $OutputFolder "$($item.ToLowerInvariant()).xml"
                $result = Invoke-Pester -Configuration $config
                $record.TotalCount = $result.TotalCount
                $record.FailedCount = $result.FailedCount + $result.FailedContainersCount
                $record.Files = @($result.Tests | Where-Object Result -EQ 'Failed' | ForEach-Object { $_.ExpandedPath -join ' > ' })
                $record.Errors = @($result.Tests | Where-Object Result -eq 'Failed' | ForEach-Object {
                    $_.ErrorRecord | ForEach-Object { "$($_.Exception.Message)`n$($_.ScriptStackTrace)" }
                })
                $record.Errors += @($result.Containers | Where-Object { $_.ErrorRecord } | ForEach-Object {
                    $_.ErrorRecord | ForEach-Object { "$($_.Exception.Message)`n$($_.ScriptStackTrace)" }
                })
                if ($result.Result -ne 'Passed' -and $record.FailedCount -eq 0) { $record.FailedCount = 1 }
            }
        }
        if ($record.FailedCount -gt 0) { $record.Result = 'Failed' }
    }
    catch {
        $record.Result = 'Failed'
        $record.FailedCount = [math]::Max(1, $record.FailedCount)
        $record.Errors += $_.ToString()
    }
    [pscustomobject]$record | ConvertTo-Json -Depth 8 |
        Set-Content -LiteralPath (Join-Path $OutputFolder "check-$($item.ToLowerInvariant()).json") -Encoding utf8
    [pscustomobject]$record
}
$results | Format-Table Name, Result, TotalCount, FailedCount -AutoSize | Out-Host
if (@($results | Where-Object Result -EQ 'Failed').Count) { throw 'Offline validation failed. See check-*.json and NUnit XML in the output folder.' }
