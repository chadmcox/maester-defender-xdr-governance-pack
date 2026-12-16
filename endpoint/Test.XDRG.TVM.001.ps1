function Test-XdrgExploitableCriticalVulnerability {
    [MaesterTest(
        Id = 'XDRG.TVM.001',
        Title = 'Critical vulnerabilities with a known exploit are remediated within the SLA',
        Product = 'Defender for Endpoint',
        Feature = 'vulnerability-management',
        Area = 'vulnerability-management',
        ResourceType = 'Device',
        Severity = 'Critical',
        UserImpact = 'Medium',
        ImplementationCost = 'High',
        Mitre = ('T1190', 'T1203', 'T1068'),
        Control = ('xdrg:VM-01'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:ThreatHunting.Read.All',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days after publication by which an exploitable critical vulnerability must be remediated.
        [ValidateRange(1, 365)] [int] $RemediationSlaDays = 14,

        # Most exposed devices allowed past the SLA before the test fails.
        [ValidateRange(0, 100000)] [int] $MaxExposedDevices = 0
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        $query = @"
let exploitable = DeviceTvmSoftwareVulnerabilitiesKB
    | where VulnerabilitySeverityLevel == "Critical" and IsExploitAvailable == true
    | where PublishedDate < ago($($RemediationSlaDays)d)
    | project CveId, PublishedDate, CvssScore;
DeviceTvmSoftwareVulnerabilities
| join kind=inner exploitable on CveId
| summarize Devices = dcount(DeviceId), Software = make_set(SoftwareName, 5) by CveId, PublishedDate, CvssScore
| order by Devices desc
"@
        $rows = @(Invoke-XdrgHunting -Query $query)
        $devices = @(Invoke-XdrgHunting -Query @"
let exploitable = DeviceTvmSoftwareVulnerabilitiesKB
    | where VulnerabilitySeverityLevel == "Critical" and IsExploitAvailable == true
    | where PublishedDate < ago($($RemediationSlaDays)d)
    | project CveId;
DeviceTvmSoftwareVulnerabilities
| join kind=inner exploitable on CveId
| distinct DeviceId
| summarize ExposedDevices = count()
"@)
        $exposed = if (@($devices).Count) { [int]$devices[0].ExposedDevices } else { 0 }

        $table = ConvertTo-XdrgMarkdownTable -InputObject $rows -Property CveId, CvssScore, PublishedDate, Devices, Software
        $result = "**$exposed** device(s) have $($rows.Count) critical, exploitable vulnerabilities published more than $RemediationSlaDays days ago. Allowed: $MaxExposedDevices.`n`n$table"
        Add-MtTestResultDetail -Result $result
        return ($exposed -le $MaxExposedDevices)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Vulnerability evidence could not be collected. Check Graph permissions and Advanced Hunting availability.' -Investigate
        return $false
    }
}
