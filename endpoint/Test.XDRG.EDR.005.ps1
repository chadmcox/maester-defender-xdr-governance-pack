function Test-XdrgTamperProtection {
    [MaesterTest(
        Id = 'XDRG.EDR.005',
        Title = 'Tamper protection is turned on for all devices',
        Product = 'Defender for Endpoint',
        Feature = 'tamper-protection',
        Area = 'endpoint-protection',
        ResourceType = 'Device',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1562.001'),
        Control = ('xdrg:EDR-05'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:ThreatHunting.Read.All',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Most devices allowed without tamper protection before the test fails.
        [ValidateRange(0, 100000)] [int] $MaxNonCompliantDevices = 0
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        # Matches the secure configuration by name so the query does not depend on a specific configuration id.
        $query = @"
let tamperConfigs = DeviceTvmSecureConfigurationAssessmentKB
    | where ConfigurationName contains "Tamper Protection"
    | project ConfigurationId, ConfigurationName;
DeviceTvmSecureConfigurationAssessment
| summarize arg_max(Timestamp, IsApplicable, IsCompliant, DeviceName, OSPlatform) by DeviceId, ConfigurationId
| where IsApplicable == true
| join kind=inner tamperConfigs on ConfigurationId
| summarize IsCompliant = min(toint(IsCompliant)), arg_max(Timestamp, DeviceName, OSPlatform) by DeviceId
| project DeviceName, OSPlatform, IsCompliant, LastAssessed = Timestamp
"@
        $rows = @(Invoke-XdrgHunting -Query $query)
        if (@($rows).Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No device has a tamper protection assessment. Check that Defender Vulnerability Management data is available.'
            return
        }

        $bad = @($rows | Where-Object { [int]$_.IsCompliant -eq 0 })
        $table = ConvertTo-XdrgMarkdownTable -InputObject $bad -Property DeviceName, OSPlatform, LastAssessed
        $result = "**$($bad.Count)** of $(@($rows).Count) assessed devices do not have tamper protection on. Allowed: $MaxNonCompliantDevices.`n`n$table"
        Add-MtTestResultDetail -Result $result
        return ($bad.Count -le $MaxNonCompliantDevices)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Tamper protection evidence could not be collected. Check Graph permissions and Advanced Hunting availability.' -Investigate
        return $false
    }
}
