function Test-XdrgCloudAppsVisibility {
    [MaesterTest(
        Id = 'XDRG.MDCA.001',
        Title = 'Defender for Cloud Apps receives app connector activity and cloud discovery data',
        Product = 'Defender for Cloud Apps',
        Feature = 'app-connectors',
        Area = 'saas-security',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1567', 'T1530', 'T1078.004'),
        Control = ('xdrg:MDCA-01'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = ('Graph:Scope:ThreatHunting.Read.All', 'Graph:Scope:CloudApp-Discovery.Read.All'),
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Applications (CloudAppEvents Application values) whose app connector must be sending activity.
        [MaesterParameter(Setting = 'Xdrg.RequiredCloudApps')] [string[]] $RequiredApps = @('Microsoft Exchange Online', 'Microsoft SharePoint Online', 'Microsoft OneDrive for Business', 'Microsoft Teams'),

        # Days without activity after which an app connector is treated as silent.
        [ValidateRange(1, 30)] [int] $ConnectorLookbackDays = 7,

        # Require at least one cloud discovery stream (Defender for Endpoint integration or log upload) with discovered apps.
        [bool] $RequireCloudDiscovery = $true,

        # Period of discovered app data that must be present (ISO 8601: P7D, P30D or P90D).
        [ValidateSet('P7D', 'P30D', 'P90D')] [string] $DiscoveryPeriod = 'P7D'
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        if (@($RequiredApps | Where-Object { $_ }).Count -eq 0 -and -not $RequireCloudDiscovery) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Configure RequiredApps or enable RequireCloudDiscovery to evaluate cloud app visibility.'
            return
        }
        # 1. App connectors: activity per application in CloudAppEvents
        $query = @"
CloudAppEvents
| where Timestamp > ago($($ConnectorLookbackDays)d)
| summarize Events = count(), LastSeen = max(Timestamp) by Application
| order by Events desc
"@
        $apps = @(Invoke-XdrgHunting -Query $query)
        $seen = @{}
        foreach ($a in $apps) { $seen[[string]$a.Application] = $a }
        $connectorRows = foreach ($req in $RequiredApps) {
            $hit = $seen[$req]
            [pscustomobject]@{
                Check    = 'App connector'
                Item     = $req
                Status   = if ($hit) { 'Pass' } else { 'Fail' }
                Evidence = if ($hit) { "$($hit.Events) events, last $($hit.LastSeen)" } else { "No activity in $ConnectorLookbackDays days" }
            }
        }

        # 2. Cloud discovery streams (beta): GET /security/dataDiscovery/cloudAppDiscovery/uploadedStreams
        $discoveryRows = @()
        $discoveryNote = ''
        if ($RequireCloudDiscovery) {
            $streams = @()
            try {
                $streams = @(Invoke-XdrgGraph -RelativeUri 'security/dataDiscovery/cloudAppDiscovery/uploadedStreams' -ApiVersion beta)
            }
            catch {
                $discoveryNote = 'Cloud discovery could not be read. Grant CloudApp-Discovery.Read.All and verify beta API availability.'
            }
            if (-not $discoveryNote) {
                $period = $DiscoveryPeriod
                $days = $DiscoveryPeriod -replace '\D', ''
                $discoveryRows = foreach ($s in $streams) {
                    $count = 0
                    try {
                        $page = @(Invoke-XdrgGraph -RelativeUri "security/dataDiscovery/cloudAppDiscovery/uploadedStreams/$($s.id)/microsoft.graph.security.aggregatedAppsDetails(period=duration'$period')?`$top=50&`$select=id" -ApiVersion beta)
                        $count = @($page | Where-Object { $_.id }).Count
                    }
                    catch {
                        $count = -1
                        $discoveryNote = 'Discovered app evidence could not be read completely. Verify CloudApp-Discovery.Read.All and beta API availability.'
                    }
                    [pscustomobject]@{
                        Check    = 'Cloud discovery'
                        Item     = if ($s.displayName) { $s.displayName } else { $s.id }
                        Status   = if ($count -gt 0) { 'Pass' } else { 'Fail' }
                        Evidence = switch ($count) { -1 { 'Could not read discovered apps' } 0 { "No apps discovered in $days days" } default { "$count+ apps discovered in $days days" } }
                    }
                }
                $discoveryRows = @($discoveryRows)
                if ($discoveryRows.Count -eq 0) {
                    $discoveryRows = @([pscustomobject]@{ Check = 'Cloud discovery'; Item = 'Any stream'; Status = 'Fail'; Evidence = 'No cloud discovery streams exist' })
                }
            }
        }

        $rows = @($connectorRows) + @($discoveryRows)
        $connFail = @($connectorRows | Where-Object Status -EQ 'Fail')
        $discOk = (-not $RequireCloudDiscovery) -or (@($discoveryRows | Where-Object Status -EQ 'Pass').Count -gt 0)
        $table = ConvertTo-XdrgMarkdownTable -InputObject $rows -Property Check, Item, Status, Evidence
        $other = ConvertTo-XdrgMarkdownTable -InputObject $apps -Property Application, Events, LastSeen -Top 15

        if ($discoveryNote) {
            Add-MtTestResultDetail -Result "$discoveryNote`n`n$table`n`n**All applications sending activity:**`n`n$other" -Investigate
            return $false
        }
        $headline = if ($connFail.Count -eq 0 -and $discOk) {
            'Defender for Cloud Apps is receiving activity from every required app connector and cloud discovery data.'
        }
        else {
            "Defender for Cloud Apps visibility is incomplete: $($connFail.Count) required app connector(s) silent; cloud discovery $(if ($discOk) { 'working' } else { 'missing or empty' })."
        }
        Add-MtTestResultDetail -Result "$headline`n`n$table`n`n**All applications sending activity ($ConnectorLookbackDays days):**`n`n$other"
        return ($connFail.Count -eq 0 -and $discOk)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Cloud app evidence could not be collected. Check Graph permissions and Advanced Hunting availability.' -Investigate
        return $false
    }
}
