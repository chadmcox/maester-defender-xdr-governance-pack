function Test-XdrgSiemRetention {
    [MaesterTest(
        Id = 'XDRG.LOG.001',
        Title = 'Defender XDR tables and SIEM retention are configured',
        Product = 'Microsoft Sentinel',
        RelatedProduct = ('Defender XDR'),
        Feature = 'data-retention',
        Area = 'logging',
        ResourceType = 'Workspace',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1070', 'T1562.008'),
        Control = ('xdrg:LOG-01'),
        Service = 'Azure',
        Permission = 'Azure:Role:Reader',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Resource ID of the Microsoft Sentinel Log Analytics workspace (/subscriptions/.../workspaces/<name>).
        [MaesterParameter(Setting = 'Xdrg.SentinelWorkspaceResourceId')] [string] $WorkspaceResourceId = '',

        # Tables that must exist in the workspace with the required retention.
        [string[]] $RequiredTables = @('SecurityIncident', 'SecurityAlert', 'AlertInfo', 'AlertEvidence', 'DeviceProcessEvents', 'DeviceNetworkEvents', 'DeviceLogonEvents', 'DeviceEvents', 'EmailEvents', 'IdentityLogonEvents', 'CloudAppEvents'),

        # Fewest days of analytics (interactive) retention each required table must keep.
        [ValidateRange(4, 730)] [int] $MinAnalyticsRetentionDays = 90,

        # Fewest days of total retention (analytics plus long-term / data lake) each required table must keep.
        [ValidateRange(4, 4383)] [int] $MinTotalRetentionDays = 365,

        # Require the Microsoft Defender XDR data connector (kind MicrosoftThreatProtection) in the workspace.
        [bool] $RequireXdrConnector = $true
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"

    if ([string]::IsNullOrWhiteSpace($WorkspaceResourceId)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Set GlobalSettings "Xdrg.SentinelWorkspaceResourceId" to the resource ID of your Microsoft Sentinel workspace.'
        return
    }
    if (-not (Test-XdrgConnection Azure)) { return }
    try {
        $ws = $WorkspaceResourceId.TrimEnd('/')

        $workspace = Invoke-XdrgArm -Path $ws -ApiVersion '2023-09-01'
        if ($null -eq $workspace) {
            Add-MtTestResultDetail -Result "The workspace ``$ws`` was not found, or the identity has no access to it."
            return $false
        }
        $defaultRetention = [int]$workspace.properties.retentionInDays

        $rows = [System.Collections.Generic.List[object]]::new()

        $onboard = Invoke-XdrgArm -Path "$ws/providers/Microsoft.SecurityInsights/onboardingStates/default" -ApiVersion '2024-09-01'
        $rows.Add([pscustomobject]@{ Check = 'Microsoft Sentinel'; Item = $workspace.name; Status = if ($onboard) { 'Pass' } else { 'Fail' }; Detail = if ($onboard) { 'Onboarded' } else { 'Sentinel is not enabled on this workspace' } })

        if ($RequireXdrConnector) {
            $connectors = Invoke-XdrgArm -Path "$ws/providers/Microsoft.SecurityInsights/dataConnectors" -ApiVersion '2024-09-01'
            $xdr = @($connectors.value | Where-Object { $_.kind -eq 'MicrosoftThreatProtection' }) | Select-Object -First 1
            $on = @()
            $detail = if ($xdr) {
                $types = $xdr.properties.dataTypes
                $on = @($types.PSObject.Properties | Where-Object { $_.Value.state -eq 'enabled' } | ForEach-Object { $_.Name })
                "Connected; enabled data types: $(if ($on.Count) { $on -join ', ' } else { 'none reported' })"
            }
            else { 'No Microsoft Defender XDR connector in this workspace' }
            $rows.Add([pscustomobject]@{ Check = 'Defender XDR connector'; Item = 'MicrosoftThreatProtection'; Status = if ($xdr -and $on.Count) { 'Pass' } else { 'Fail' }; Detail = $detail })
        }

        foreach ($t in $RequiredTables) {
            $table = Invoke-XdrgArm -Path "$ws/tables/$t" -ApiVersion '2023-09-01'
            if ($null -eq $table) {
                $rows.Add([pscustomobject]@{ Check = 'Table'; Item = $t; Status = 'Fail'; Detail = 'Not configured in the workspace' })
                continue
            }
            $p = $table.properties
            $analytic = if ([int]$p.retentionInDays -gt 0) { [int]$p.retentionInDays } else { $defaultRetention }
            $total = if ([int]$p.totalRetentionInDays -gt 0) { [int]$p.totalRetentionInDays } else { $analytic }
            $problems = @()
            if ($p.plan -and $p.plan -ne 'Analytics') { $problems += "plan $($p.plan) is not Analytics" }
            if ($analytic -lt $MinAnalyticsRetentionDays) { $problems += "analytics $analytic < $MinAnalyticsRetentionDays days" }
            if ($total -lt $MinTotalRetentionDays) { $problems += "total $total < $MinTotalRetentionDays days" }
            $rows.Add([pscustomobject]@{
                    Check  = 'Table'
                    Item   = $t
                    Status = if ($problems.Count) { 'Fail' } else { 'Pass' }
                    Detail = "Plan $($p.plan); analytics $analytic days; total $total days$(if ($problems.Count) { ' - ' + ($problems -join '; ') })"
                })
        }

        $failing = @($rows | Where-Object Status -EQ 'Fail')
        $view = ConvertTo-XdrgMarkdownTable -InputObject $rows.ToArray() -Property Check, Item, Status, Detail -Top 60
        $head = if ($failing.Count -eq 0) {
            "Workspace **$($workspace.name)** has every required table configured with at least $MinAnalyticsRetentionDays days analytics and $MinTotalRetentionDays days total retention. ARM configuration does not prove recent ingestion."
        }
        else {
            "**$($failing.Count)** check(s) failed for workspace **$($workspace.name)**."
        }
        Add-MtTestResultDetail -Result "$head`n`n$view"
        return ($failing.Count -eq 0)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Sentinel retention evidence could not be collected. Verify the Az connection, workspace Reader access and ARM API availability.' -Investigate
        return $false
    }
}
