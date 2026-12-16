<#
.SYNOPSIS
Plans or publishes CI failures and aggregated Maester XDRG findings using gh REST.
.DESCRIPTION
Writes require -Publish; the default and -DryRun only read GitHub and return plans.
Use a single Maester TestResults-*.json file (top-level Tests array), not a directory
or a merged multi-tenant report. Instances are grouped by their XDRG base test ID.
Maester 3 exports schema 2.1 with top-level Tests; Control can also contain
crosswalk references. Summaries count XDRG result rows and base tests separately.
CI input is an array of { Name, Result, TotalCount, FailedCount, Errors, Files }.
Only allowlisted result fields are published. Error rows never publish exception
details. Other markdown is bounded and defensively redacted; review dry-run plans
before enabling publication of custom tests. No raw objects/diagnostics are included.
Requires gh authentication with issues read/write permission. No Graph permissions.
.EXAMPLE
.\tools\Publish-XdrgIssues.ps1 -Mode CI -ResultsPath .\checks.json -Repository owner/repo -DryRun
.EXAMPLE
.\tools\Publish-XdrgIssues.ps1 -Mode Tenant -ResultsPath .\TestResults-2026-12-16.json -Repository owner/repo -Publish
#>
[CmdletBinding()]
param(
    [ValidateSet('CI', 'Tenant')] [string] $Mode,
    [string] $ResultsPath,
    [string] $Repository = $env:GITHUB_REPOSITORY,
    [string] $RunUrl,
    [string] $CommitSha = $env:GITHUB_SHA,
    [switch] $DryRun,
    [switch] $Publish,
    [string] $FrameworkPath = (Join-Path $PSScriptRoot '..\frameworks\xdrg.json')
)

function Protect-XdrgIssueText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()] [string] $Text,
        [ValidateRange(1, 1000)] [int] $MaxLines = 200,
        [ValidateRange(20, 60000)] [int] $MaxLength = 40000
    )

    foreach ($entry in Get-ChildItem Env:) {
        if ($entry.Name -match '(?i)TOKEN|SECRET|PASSWORD|TENANT|CLIENT.?ID|API.?KEY|ACCESS.?KEY|CREDENTIAL' -and $entry.Value.Length -ge 4) {
            $Text = $Text.Replace($entry.Value, '[REDACTED]')
        }
    }
    # Raw response blocks are not useful issue evidence and may contain unlabelled secrets.
    $Text = $Text -replace '(?s)```.*?(?:```|\z)', '[REDACTED code block]'
    $Text = $Text -replace '(?s)~~~.*?(?:~~~|\z)', '[REDACTED code block]'
    $Text = $Text -replace '(?s)\{.*?\}|\[\s*\{.*?\}\s*\]', '[REDACTED structured data]'
    $Text = $Text -replace '(?s)<\?xml.*\z|<[A-Za-z][A-Za-z0-9:-]*(?:\s[^>]*|)>.*</[A-Za-z][A-Za-z0-9:-]*>', '[REDACTED XML/HTML]'
    $Text = $Text -replace '(?im)^[^\r\n]*(?:raw response|response body)[^\r\n]*', '[REDACTED response]'
    $Text = $Text -replace '(?im)^[^\r\n]*(?:authorization|bearer|password|secret|token|api[-_ ]?key|client[-_ ]?id|tenant[-_ ]?id|set-cookie|cookie)\s*[:= ]+[^\r\n]*', '[REDACTED credential line]'
    $Text = $Text -replace '(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|\b[0-9a-f]{32}\b', '[REDACTED ID]'
    $Text = $Text -replace '(?i)\b(?:gh[pousr]_[a-z0-9_]+|github_pat_[a-z0-9_]+|eyJ[a-z0-9_-]+(?:\.[a-z0-9_-]+){1,2})\b', '[REDACTED token]'
    $Text = $Text -replace '[A-Za-z0-9_+/=-]{48,}', '[REDACTED value]'
    $Text = $Text -replace '(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', '[REDACTED email]'
    $Text = $Text -replace '(?i)https?://[^\s<>")]+', '[REDACTED URL]'
    $Text = $Text -replace '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', ''
    $Text = $Text.Replace('@', '&#64;')
    $lines = @($Text -split '\r?\n')
    if ($lines.Count -gt $MaxLines) {
        $Text = if ($MaxLines -eq 1) { $lines[0] + ' [truncated]' }
        else { ($lines[0..($MaxLines - 2)] -join "`n") + "`n[truncated]" }
    }
    if ($Text.Length -gt $MaxLength) { $Text = $Text.Substring(0, $MaxLength - 12) + "`n[truncated]" }
    return $Text
}

function Invoke-XdrgGitHubRest {
    [CmdletBinding()]
    param(
        [ValidateSet('GET', 'POST', 'PATCH')] [string] $Method = 'GET',
        [Parameter(Mandatory)] [string] $Endpoint,
        [hashtable] $Payload,
        [switch] $Paginate
    )
    $arguments = @('api', '--method', $Method, $Endpoint, '--header', 'Accept: application/vnd.github+json')
    if ($Paginate) { $arguments += @('--paginate', '--slurp') }
    if ($Payload) { $arguments += @('--input', '-') }
    $previousPrompt = $env:GH_PROMPT_DISABLED
    try {
        $env:GH_PROMPT_DISABLED = '1'
        $raw = if ($Payload) { $Payload | ConvertTo-Json -Depth 8 -Compress | & gh @arguments 2>$null }
        else { & gh @arguments 2>$null }
        if ($LASTEXITCODE -ne 0) { throw 'GitHub REST request failed; check authentication and issues permission.' }
        if ($raw) {
            $parsed = ($raw -join "`n") | ConvertFrom-Json -ErrorAction Stop
            if ($Paginate) { foreach ($page in $parsed) { foreach ($item in $page) { $item } } }
            else { $parsed }
        }
    } catch {
        # Native command failures and API response bodies can contain credentials.
        throw 'GitHub REST request failed; no response body was logged. Check authentication and issues permission.'
    } finally { $env:GH_PROMPT_DISABLED = $previousPrompt }
}

function Invoke-XdrgIssueReporting {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateSet('CI', 'Tenant')] [string] $Mode,
        [Parameter(Mandatory)] [string] $ResultsPath,
        [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')] [string] $Repository,
        [string] $RunUrl,
        [string] $CommitSha,
        [switch] $DryRun,
        [switch] $Publish,
        [string] $FrameworkPath = (Join-Path $PSScriptRoot '..\frameworks\xdrg.json')
    )
    if ($DryRun -and $Publish) { throw 'Choose either DryRun or Publish, not both.' }
    $writeEnabled = $Publish -and -not $DryRun
    if ($RunUrl -and $RunUrl -notmatch '^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/runs/[0-9]+(?:/attempts/[0-9]+)?$') {
        throw 'RunUrl must be a GitHub Actions run URL without query parameters.'
    }
    if ($CommitSha -and $CommitSha -notmatch '^[a-fA-F0-9]{7,40}$') { throw 'CommitSha must be a Git SHA.' }
    try { $inputData = Get-Content -LiteralPath $ResultsPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'Cannot read result JSON; input content was not logged.' }
    $framework = $null
    if ($Mode -eq 'Tenant') {
        if (-not $inputData.PSObject.Properties['Tests'] -or $inputData.Tests -isnot [array] -or $inputData.PSObject.Properties['Tenants']) {
            throw 'Tenant input must be one Maester report with a Tests array.'
        }
        try { $framework = Get-Content -LiteralPath $FrameworkPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
        catch { throw 'Cannot read framework JSON; input content was not logged.' }
        $rows = @($inputData.Tests | Where-Object { $_.Id -match '^XDRG\.[A-Z]+\.\d{3}(?:\.|$)' })
        $groups = @($rows | Group-Object { [regex]::Match($_.Id, '^XDRG\.[A-Z]+\.\d{3}').Value.ToUpperInvariant() })
    } else {
        $rows = @($inputData)
        if (@($rows | Where-Object { -not $_.Name -or $_.Result -notin 'Passed', 'Failed' }).Count) {
            throw 'CI input must contain Name and Result (Passed or Failed) for every check.'
        }
        $groups = @($rows | Group-Object Name)
    }
    $issues = @(Invoke-XdrgGitHubRest -Endpoint "repos/$Repository/issues?state=open&per_page=100" -Paginate |
        Where-Object { -not $_.pull_request })
    $knownLabels = @{}
    if ($writeEnabled) {
        foreach ($label in @(Invoke-XdrgGitHubRest -Endpoint "repos/$Repository/labels?per_page=100" -Paginate)) { $knownLabels[$label.name] = $true }
    }
    $plans = [System.Collections.Generic.List[object]]::new()
    $nonpassing = [System.Collections.Generic.List[string]]::new()
    $checkSummary = [System.Collections.Generic.List[string]]::new()
    $resultStates = @('Passed', 'Failed', 'Investigate', 'Skipped', 'Error', 'NotRun', 'Other')
    $instanceCounts = @{}
    $baseCounts = @{}
    foreach ($resultState in $resultStates) {
        $instanceCounts[$resultState] = 0
        $baseCounts[$resultState] = 0
    }
    $areaLabels = @{
        EDR = 'endpoint'; TVM = 'endpoint'; MDI = 'identity'; MDCA = 'cloudapps'
        MDO = 'email'; GOV = 'governance'; OPS = 'operations'; SS = 'securescore'; LOG = 'logging'
    }
    $passed = 0
    $held = 0
    foreach ($group in $groups) {
        $members = @($group.Group)
        $states = @($members | ForEach-Object { [string]$_.Result })
        $failure = @($states | Where-Object { $_ -in 'Failed', 'Error', 'Investigate' }).Count -gt 0
        $fullyPassed = @($states | Where-Object { $_ -ne 'Passed' }).Count -eq 0
        $labels = @('xdrg-bug')
        $prefix = ''
        if ($Mode -eq 'CI') {
            $name = Protect-XdrgIssueText ($group.Name -replace '[\r\n]+', ' ') -MaxLines 1 -MaxLength 180
            $title = "[CI] $name failing"
            $existing = @($issues | Where-Object { $_.title -eq $title })
            $totalCount = ($members | Measure-Object TotalCount -Sum).Sum
            $failedCount = ($members | Measure-Object FailedCount -Sum).Sum
            $checkResult = if ($failure) { 'Failed' } else { 'Passed' }
            $checkSummary.Add("| $($name.Replace('|', '\|')) | $checkResult | $totalCount | $failedCount |")
            $body = "## CI check: $name`n`nResult: $($states -join ', ')`n"
            $body += "Total: $totalCount; Failed: $failedCount`n"
            $files = Protect-XdrgIssueText (($members | ForEach-Object { $_.Files }) -join "`n") -MaxLines 60 -MaxLength 8000
            $errors = Protect-XdrgIssueText (($members | ForEach-Object { $_.Errors }) -join "`n") -MaxLines 60 -MaxLength 20000
            $body += "`n### Test names / files`n$files`n`n### Errors (maximum 60 lines)`n$errors`n"
        } else {
            $prefix = "[$($group.Name)]"
            $state = if ($states -contains 'Error') { 'Error' } elseif ($states -contains 'Failed') { 'Failed' }
            elseif ($states -contains 'Investigate') { 'Investigate' } elseif ($fullyPassed) { 'Passed' } else { 'Skipped / NotRun' }
            foreach ($instanceState in $states) {
                $key = if ($instanceCounts.ContainsKey($instanceState)) { $instanceState } else { 'Other' }
                $instanceCounts[$key]++
            }
            $baseState = if ($state -in $resultStates) { $state } elseif ($states -contains 'Skipped') { 'Skipped' }
            elseif ($states -contains 'NotRun') { 'NotRun' } else { 'Other' }
            $baseCounts[$baseState]++
            $title = "$prefix $state"
            $existing = @($issues | Where-Object { $_.title.StartsWith("$prefix ", [StringComparison]::OrdinalIgnoreCase) })
            $areaCode = ($group.Name -split '\.')[1]
            $area = if ($areaLabels.ContainsKey($areaCode)) { $areaLabels[$areaCode] } else { $areaCode.ToLowerInvariant() }
            $labels = @('xdrg-finding', "area:$area")
            if ($states -contains 'Error') { $labels += 'xdrg-bug' }
            $references = @($members | ForEach-Object { $_.Control } | Where-Object { $_ } | Sort-Object -Unique)
            $controls = @($references | Where-Object { $_ -like 'xdrg:*' })
            $related = @(@($references | Where-Object { $_ -notlike 'xdrg:*' }) +
                @($framework.Requirements | Where-Object { "xdrg:$($_.Id)" -in $controls } |
                    ForEach-Object { $_.Related }) | Sort-Object -Unique)
            $metadata = "## $($group.Name)`n`nTest title: $(($members.Title | Sort-Object -Unique) -join '; ')`n"
            $metadata += "Result: $state; instances: $($members.Count)`nSeverity: $(($members.Severity | Sort-Object -Unique) -join ', ')`n"
            $metadata += "Control: $($controls -join ', ')`nRelated: $($related -join ', ')`n"
            $body = Protect-XdrgIssueText $metadata -MaxLines 40 -MaxLength 10000
            $detail = foreach ($member in $members) {
                "$($member.Id): $($member.Result)"
                if ($member.Result -eq 'Error') { 'Execution error. Exception details intentionally withheld; review the private run.' }
                elseif ($member.ResultDetail.TestResult -is [string]) { $member.ResultDetail.TestResult }
            }
            $body += "`n`n### Detail (maximum 200 lines)`n$(Protect-XdrgIssueText ($detail -join "`n") -MaxLines 200 -MaxLength 30000)`n"
        }
        $body += "`nCommit SHA: $CommitSha`nRun: $RunUrl`n"
        $nonpassingText = if ($Mode -eq 'Tenant') {
            $testTitles = Protect-XdrgIssueText (($members.Title | Sort-Object -Unique) -join '; ') -MaxLines 1 -MaxLength 500
            "${title}: $testTitles (instances: $($members.Count))"
        } else { $title }
        if ($failure) { $nonpassing.Add($nonpassingText) }
        elseif ($fullyPassed) { $passed++ }
        else { $held++; $nonpassing.Add($nonpassingText) }
        if (-not $failure -and -not $fullyPassed) { continue }
        if ($failure -and $writeEnabled) {
            foreach ($label in $labels) {
                if (-not $knownLabels.ContainsKey($label)) {
                    $color = switch ($label) { 'xdrg-bug' { 'd73a4a' } 'xdrg-finding' { 'fbca04' } default { 'c5def5' } }
                    $null = Invoke-XdrgGitHubRest -Method POST -Endpoint "repos/$Repository/labels" -Payload @{ name = $label; color = $color }
                    $knownLabels[$label] = $true
                }
            }
        }
        if ($failure -and $existing.Count -eq 0) {
            $plans.Add([pscustomobject]@{ Action = 'Create'; Number = $null; Title = $title; Labels = $labels; Body = $body })
            if ($writeEnabled) {
                $null = Invoke-XdrgGitHubRest -Method POST -Endpoint "repos/$Repository/issues" -Payload @{ title = $title; body = $body; labels = $labels }
            }
        } elseif ($failure) {
            $issue = $existing[0]
            $missingLabels = @($labels | Where-Object { $_ -notin @($issue.labels | ForEach-Object { $_.name }) })
            if ($issue.title -cne $title -or $missingLabels.Count) {
                $plans.Add([pscustomobject]@{ Action = 'Update'; Number = $issue.number; Title = $title; Labels = $labels; Body = $null })
                if ($writeEnabled) {
                    $null = Invoke-XdrgGitHubRest -Method PATCH -Endpoint "repos/$Repository/issues/$($issue.number)" -Payload @{ title = $title }
                    if ($missingLabels.Count) {
                        $null = Invoke-XdrgGitHubRest -Method POST -Endpoint "repos/$Repository/issues/$($issue.number)/labels" -Payload @{ labels = $missingLabels }
                    }
                }
            }
            $plans.Add([pscustomobject]@{ Action = 'Comment'; Number = $issue.number; Title = $title; Labels = $labels; Body = $body })
            if ($writeEnabled) { $null = Invoke-XdrgGitHubRest -Method POST -Endpoint "repos/$Repository/issues/$($issue.number)/comments" -Payload @{ body = $body } }
        } elseif ($fullyPassed) {
            foreach ($issue in $existing) {
                $plans.Add([pscustomobject]@{ Action = 'Close'; Number = $issue.number; Title = $title; Labels = @(); Body = $body })
                if ($writeEnabled) {
                    $null = Invoke-XdrgGitHubRest -Method POST -Endpoint "repos/$Repository/issues/$($issue.number)/comments" -Payload @{ body = "All observed instances passed.`n`n$body" }
                    $null = Invoke-XdrgGitHubRest -Method PATCH -Endpoint "repos/$Repository/issues/$($issue.number)" -Payload @{ state = 'closed'; state_reason = 'completed' }
                }
            }
        }
    }
    $counts = @{}
    foreach ($action in 'Create', 'Update', 'Comment', 'Close') { $counts[$action] = @($plans | Where-Object Action -eq $action).Count }
    $summary = "## XDRG $Mode issue reporting`n`n"
    $summary += "Publication: $(if ($writeEnabled) { 'Publish' } else { 'Dry run (no writes)' })`n`n"
    $summary += "Checks: $($groups.Count); Passed: $passed; Nonpassing: $($nonpassing.Count); Held (skipped/not run): $held`n`n"
    if ($Mode -eq 'CI') {
        $summary += "### CI checks`n`n| Check | Result | Total | Failed |`n| --- | --- | ---: | ---: |`n"
        $summary += ($checkSummary -join "`n") + "`n`n"
    } else {
        $summary += "XDRG instances (result rows): $($rows.Count); Base tests: $($groups.Count)`n`n"
        $summary += "### Tenant results`n`n| Scope | Total | Passed | Failed | Investigate | Skipped | Error | NotRun | Other |`n"
        $summary += "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |`n"
        $summary += "| Instances (result rows) | $($rows.Count) | $(($resultStates | ForEach-Object { $instanceCounts[$_] }) -join ' | ') |`n"
        $summary += "| Base tests | $($groups.Count) | $(($resultStates | ForEach-Object { $baseCounts[$_] }) -join ' | ') |`n`n"
        $summary += "Base-test precedence: Error, Failed, Investigate, then Passed only when every instance passes; otherwise Skipped/NotRun/Other.`n`n"
    }
    $summary += "Create: $($counts.Create); Update: $($counts.Update); Comment: $($counts.Comment); Close: $($counts.Close)`n`n### Nonpassing`n"
    $summary += if ($nonpassing.Count) { ($nonpassing | ForEach-Object { "- $_" }) -join "`n" } else { '- None' }
    if ($env:GITHUB_STEP_SUMMARY) { Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value $summary -Encoding utf8 }
    [pscustomobject]@{ Mode = $Mode; Published = [bool]$writeEnabled; Counts = $counts; Nonpassing = @($nonpassing); Plans = @($plans); Summary = $summary }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-XdrgIssueReporting -Mode $Mode -ResultsPath $ResultsPath -Repository $Repository `
        -RunUrl $RunUrl -CommitSha $CommitSha -DryRun:$DryRun -Publish:$Publish -FrameworkPath $FrameworkPath
}
