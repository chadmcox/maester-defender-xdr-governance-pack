function Test-XdrgEndpointOnboardingCoverage {
    [MaesterTest(
        Id = 'XDRG.EDR.002',
        Title = 'Discovered devices that can be onboarded to Defender for Endpoint are onboarded',
        Product = 'Defender for Endpoint',
        Feature = 'device-discovery',
        Area = 'asset-management',
        ResourceType = 'Device',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1562.001'),
        Control = ('xdrg:EDR-02'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:ThreatHunting.Read.All',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Highest share, in percent, of onboardable devices that may still be un-onboarded.
        [ValidateRange(0, 100)] [int] $MaxNotOnboardedPercent = 5,

        # Only devices seen within this many days are counted.
        [ValidateRange(1, 30)] [int] $LookbackDays = 7
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        $query = @"
DeviceInfo
| where Timestamp > ago($($LookbackDays)d)
| summarize arg_max(Timestamp, OnboardingStatus, DeviceName, OSPlatform, DeviceType) by DeviceId
| where OnboardingStatus in ("Onboarded", "Can be onboarded")
| project DeviceName, OSPlatform, DeviceType, OnboardingStatus, LastSeen = Timestamp
"@
        $rows = @(Invoke-XdrgHunting -Query $query)
        $total = @($rows).Count
        $notOnboarded = @($rows | Where-Object { $_.OnboardingStatus -eq 'Can be onboarded' })

        if ($total -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No onboarded or onboardable devices were found. Check that device discovery is turned on.'
            return
        }

        $pct = [math]::Round(100 * $notOnboarded.Count / $total, 1)
        $table = ConvertTo-XdrgMarkdownTable -InputObject $notOnboarded -Property DeviceName, OSPlatform, DeviceType, LastSeen
        $result = "**$($notOnboarded.Count)** of $total onboardable devices ($pct%) are not onboarded. Allowed: $MaxNotOnboardedPercent%.`n`n$table"
        Add-MtTestResultDetail -Result $result
        return ((100 * $notOnboarded.Count) -le ($MaxNotOnboardedPercent * $total))
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Device discovery evidence could not be collected. Check Graph permissions and Advanced Hunting availability.' -Investigate
        return $false
    }
}
