function Test-XdrgEndpointSensorHealth {
    [MaesterTest(
        Id = 'XDRG.EDR.001',
        Title = 'Onboarded devices report a healthy Defender for Endpoint sensor',
        Product = 'Defender for Endpoint',
        Feature = 'sensor-health',
        Area = 'endpoint-protection',
        ResourceType = 'Device',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1562.001'),
        Control = ('xdrg:EDR-01'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:ThreatHunting.Read.All',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Highest share of onboarded devices, in percent, allowed to have a sensor that is not Active.
        [ValidateRange(0, 100)] [int] $MaxUnhealthyPercent = 2,

        # Only devices seen within this many days are counted.
        [ValidateRange(1, 30)] [int] $LookbackDays = 7
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        $query = @"
DeviceInfo
| where Timestamp > ago($($LookbackDays)d)
| summarize arg_max(Timestamp, SensorHealthState, OnboardingStatus, DeviceName, OSPlatform) by DeviceId
| where OnboardingStatus == "Onboarded"
| project DeviceName, OSPlatform, SensorHealthState, LastSeen = Timestamp
"@
        $rows = @(Invoke-XdrgHunting -Query $query)
        $total = @($rows).Count
        $unhealthy = @($rows | Where-Object { $_.SensorHealthState -ne 'Active' })

        if ($total -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "No onboarded devices were seen in the last $LookbackDays days."
            return
        }

        $pct = [math]::Round(100 * $unhealthy.Count / $total, 1)
        $passed = (100 * $unhealthy.Count) -le ($MaxUnhealthyPercent * $total)
        $table = ConvertTo-XdrgMarkdownTable -InputObject $unhealthy -Property DeviceName, OSPlatform, SensorHealthState, LastSeen

        $result = "**$($unhealthy.Count)** of $total onboarded devices ($pct%) have a sensor that is not Active. Allowed: $MaxUnhealthyPercent%.`n`n$table"
        Add-MtTestResultDetail -Result $result
        return $passed
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Endpoint health evidence could not be collected. Check Graph permissions and Advanced Hunting availability.' -Investigate
        return $false
    }
}
