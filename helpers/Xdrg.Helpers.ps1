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
