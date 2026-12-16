<#
.SYNOPSIS
    Shared helpers for the Defender XDR Governance Pack (XDRG).
.DESCRIPTION
    Dot-source from inside a test function:
        . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    This file is not named Test.*.ps1, so Maester never discovers it as a test.
#>

function Invoke-XdrgGraph {
    <#
    .SYNOPSIS
        GET a Microsoft Graph collection and follow @odata.nextLink.
        Used for the security/* endpoints instead of Invoke-MtGraphRequest so that
        no ConsistencyLevel header or $count is added to APIs that do not support them.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $RelativeUri,
        [ValidateSet('v1.0', 'beta')] [string] $ApiVersion = 'v1.0',
        [int] $MaxPages = 50
    )
    $uri   = "https://graph.microsoft.com/$ApiVersion/$RelativeUri"
    $items = [System.Collections.Generic.List[object]]::new()
    $page  = 0
    while ($uri -and $page -lt $MaxPages) {
        $resp = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType Hashtable
        if ($resp.ContainsKey('value')) { foreach ($v in $resp.value) { $items.Add($v) } }
        else { $items.Add($resp) }
        $uri = $resp['@odata.nextLink']
        $page++
    }
    return , $items.ToArray()
}

function Invoke-XdrgHunting {
    <#
    .SYNOPSIS
        Run an Advanced Hunting (KQL) query through Microsoft Graph and return the result rows.
    .NOTES
        Requires ThreatHunting.Read.All. Advanced Hunting keeps 30 days of data and applies
        per-tenant quotas, so keep queries summarised and time-bounded.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Query)

    $body = @{ Query = $Query } | ConvertTo-Json -Depth 3
    $resp = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/security/runHuntingQuery' `
            -Body $body -ContentType 'application/json' -OutputType Hashtable
    return , @($resp.results)
}

function ConvertTo-XdrgMarkdownTable {
    <#
    .SYNOPSIS
        Render a list of objects or hashtables as a Markdown table for Add-MtTestResultDetail.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $InputObject,
        [Parameter(Mandatory)] [string[]] $Property,
        [int] $Top = 25
    )
    if (-not $InputObject -or $InputObject.Count -eq 0) { return '' }
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.AppendLine('| ' + ($Property -join ' | ') + ' |')
    $null = $sb.AppendLine('|' + (($Property | ForEach-Object { ' --- ' }) -join '|') + '|')
    foreach ($row in ($InputObject | Select-Object -First $Top)) {
        $cells = foreach ($p in $Property) {
            $v = if ($row -is [System.Collections.IDictionary]) { $row[$p] } else { $row.$p }
            if ($v -is [System.Collections.IEnumerable] -and $v -isnot [string]) { $v = ($v -join ', ') }
            ([string]$v) -replace '\|', '\|' -replace "`r?`n", ' '
        }
        $null = $sb.AppendLine('| ' + ($cells -join ' | ') + ' |')
    }
    if ($InputObject.Count -gt $Top) { $null = $sb.AppendLine("`nShowing $Top of $($InputObject.Count).") }
    return $sb.ToString()
}

function Get-XdrgSecureScoreMap {
    <#
    .SYNOPSIS
        Load the Secure Score control -> xdrg requirement crosswalk.
    #>
    [CmdletBinding()]
    param()
    $path = Join-Path $PSScriptRoot 'securescore-map.json'
    if (-not (Test-Path $path)) { return @{} }
    $json = Get-Content -Path $path -Raw | ConvertFrom-Json
    $map  = @{}
    foreach ($p in $json.Mappings.PSObject.Properties) { $map[$p.Name] = $p.Value }
    return $map
}

#region Custom detection rules

function Get-XdrgDetectionRule {
    <#
    .SYNOPSIS
        List Defender XDR custom detection rules (GET /security/rules/detectionRules).
    .NOTES
        v1.0 since October 2026. isEnabled, lastRunDetails, detectorId, schedule.period,
        alertTemplate.category and alertTemplate.mitreTechniques were removed on 2026-10-01;
        use status, schedule.frequency and alertTemplate.tactics instead.
    #>
    [CmdletBinding()]
    param([ValidateSet('v1.0', 'beta')] [string] $ApiVersion = 'v1.0')
    return , @(Invoke-XdrgGraph -RelativeUri 'security/rules/detectionRules' -ApiVersion $ApiVersion)
}

function ConvertFrom-XdrgDuration {
    <# .SYNOPSIS Convert an ISO 8601 duration (PT1H, P1D, PT0S) to a TimeSpan, or $null. #>
    [CmdletBinding()]
    param([string] $Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    try { return [System.Xml.XmlConvert]::ToTimeSpan($Value) } catch { return $null }
}

function Get-XdrgRuleTechnique {
    <# .SYNOPSIS MITRE techniques and sub-techniques mapped in a rule's alert template tactics. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Rule)
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($t in @($Rule.detectionAction.alertTemplate.tactics)) {
        if (-not $t) { continue }
        foreach ($tech in @($t.techniques)) {
            if (-not $tech) { continue }
            if ($tech.technique) { $out.Add([string]$tech.technique) }
            foreach ($s in @($tech.subTechniques)) { if ($s) { $out.Add([string]$s) } }
        }
        if (-not @($t.techniques).Count -and $t.tactic) { $out.Add("tactic:$($t.tactic)") }
    }
    return , @($out | Select-Object -Unique)
}

function Get-XdrgRuleAutomatedAction {
    <# .SYNOPSIS Names of the automated response actions a rule takes (isolateDevices, disableUsers, ...). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Rule)
    $names = [System.Collections.Generic.List[string]]::new()
    $set = $Rule.detectionAction.automatedActions
    if ($set -is [System.Collections.IDictionary]) {
        foreach ($k in $set.Keys) {
            if ($k -like '@odata*') { continue }
            if (@($set[$k] | Where-Object { $_ }).Count -gt 0) { $names.Add([string]$k) }
        }
    }
    foreach ($a in @($Rule.detectionAction.responseActions)) {
        if ($a -and $a['@odata.type']) { $names.Add(([string]$a['@odata.type']) -replace '#microsoft.graph.security.', '') }
    }
    return , @($names | Select-Object -Unique)
}

function Get-XdrgCustomDetectionAlert {
    <#
    .SYNOPSIS
        Alerts raised by custom detections in the last N days (GET /security/alerts_v2).
    #>
    [CmdletBinding()]
    param([ValidateRange(1, 180)] [int] $LookbackDays = 90)
    $since = (Get-Date).ToUniversalTime().AddDays(-$LookbackDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $uri   = "security/alerts_v2?`$filter=detectionSource eq 'customDetection' and createdDateTime ge $since&`$top=1000"
    return , @(Invoke-XdrgGraph -RelativeUri $uri -MaxPages 200)
}

function Test-XdrgAlertFromRule {
    <#
    .SYNOPSIS
        True when an alert was raised by the rule: matched on detectorId = rule id, or on the
        alert template title, where {{Column}} placeholders match any text.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Alert, [Parameter(Mandatory)] $Rule)
    if ($Alert.detectorId -and [string]$Alert.detectorId -eq [string]$Rule.id) { return $true }
    $title = [string]$Rule.detectionAction.alertTemplate.title
    if ([string]::IsNullOrWhiteSpace($title)) { $title = [string]$Rule.displayName }
    $parts = [regex]::Split($title, '\{\{[^}]*\}\}') | ForEach-Object { [regex]::Escape($_) }
    return ([string]$Alert.title -match ('^' + ($parts -join '.*') + '$'))
}

#endregion

#region Coverage and platform helpers (0.3.0)
function Get-XdrgShortName {
    <#
    .SYNOPSIS
        Lower-case host name without the domain suffix, for matching sensors to devices.
    #>
    [CmdletBinding()]
    param([string] $Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    return ($Name.Trim().Split('.')[0]).ToLowerInvariant()
}

function Invoke-XdrgArm {
    <#
    .SYNOPSIS
        GET an Azure Resource Manager resource through the Az.Accounts session that
        Connect-Maester -Service Azure (or Connect-AzAccount) created.
    .OUTPUTS
        The parsed JSON body, or $null when the resource does not exist (404).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $ApiVersion
    )
    if (-not (Get-Command -Name Invoke-AzRestMethod -ErrorAction SilentlyContinue)) {
        throw 'Az.Accounts is not loaded. Run Connect-Maester -Service Azure (or Connect-AzAccount) first.'
    }
    $sep  = if ($Path.Contains('?')) { '&' } else { '?' }
    $resp = Invoke-AzRestMethod -Method GET -Path "$Path$($sep)api-version=$ApiVersion"
    if ($resp.StatusCode -eq 404) { return $null }
    if ($resp.StatusCode -ge 400) { throw "Azure Resource Manager GET $Path returned $($resp.StatusCode): $($resp.Content)" }
    return ($resp.Content | ConvertFrom-Json -Depth 20)
}

function Get-XdrgEvidenceName {
    <#
    .SYNOPSIS
        Short type and display name for a Graph alerts_v2 evidence item.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Evidence)
    $type = ([string]$Evidence['@odata.type']) -replace '^#microsoft\.graph\.security\.', '' -replace 'Evidence$', ''
    $name = switch ($type) {
        'file'           { $Evidence.fileDetails.fileName }
        'process'        { $Evidence.imageFile.fileName }
        'device'         { $Evidence.deviceDnsName }
        'user'           { $Evidence.userAccount.userPrincipalName }
        'mailbox'        { $Evidence.primaryAddress }
        'analyzedMessage'{ $Evidence.subject }
        'url'            { $Evidence.url }
        'ip'             { $Evidence.ipAddress }
        'registryKey'    { $Evidence.registryKey }
        'registryValue'  { "$($Evidence.registryKey)\$($Evidence.registryValueName)" }
        default          { $Evidence.detailedRoles -join ', ' }
    }
    return [pscustomobject]@{ Type = $type; Name = [string]$name }
}
#endregion
