function Test-XdrgEdrBlockAndNetworkProtection {
    [MaesterTest(
        Id                 = 'XDRG.EDR.006',
        Title              = 'EDR in block mode and network protection are on across the fleet',
        Product            = 'Defender for Endpoint',
        Feature            = 'edr-block-mode',
        Area               = 'endpoint-protection',
        ResourceType       = 'Device',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1204', 'T1189', 'T1071'),
        Control            = ('xdrg:EDR-06'),
        Service            = 'Graph',
        License            = 'DEFENDER_XDR',
        Permission         = 'Graph:Scope:ThreatHunting.Read.All',
        Tag                = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Largest share of applicable devices, in percent, that may fail one of the configurations.
        [ValidateRange(0, 100)] [int] $MaxNonCompliantPercent = 2,

        # Regular expressions matched (case-insensitive) against ConfigurationName in the secure configuration knowledge base.
        [string[]] $ConfigurationNamePatterns = @('EDR in block mode', 'network protection')
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"

    $regex = ($ConfigurationNamePatterns | Where-Object { $_ } | ForEach-Object { $_ -replace '"', '' }) -join '|'
    $query = @"
let kb = DeviceTvmSecureConfigurationAssessmentKB
| where ConfigurationName matches regex @"(?i)($regex)"
| project ConfigurationId, ConfigurationName;
DeviceTvmSecureConfigurationAssessment
| where ConfigurationId in ((kb | project ConfigurationId))
| where IsApplicable == true
| summarize arg_max(Timestamp, IsCompliant) by DeviceId, ConfigurationId
| summarize Applicable = dcount(DeviceId), NonCompliant = dcountif(DeviceId, IsCompliant == false) by ConfigurationId
| join kind=rightouter kb on ConfigurationId
| project ConfigurationId = ConfigurationId1, ConfigurationName, Applicable = coalesce(Applicable, 0), NonCompliant = coalesce(NonCompliant, 0)
| order by NonCompliant desc
"@
    $rows = @(Invoke-XdrgHunting -Query $query)
    if ($rows.Count -eq 0) {
        Add-MtTestResultDetail -Result "No secure configuration in the Defender Vulnerability Management knowledge base matched '$regex'. Check the configuration names in **Exposure management > Recommendations** and update ``ConfigurationNamePatterns``." -Investigate
        return $null
    }

    $view = foreach ($r in $rows) {
        $applicable = [int]$r.Applicable
        $bad        = [int]$r.NonCompliant
        $pct        = if ($applicable -gt 0) { [math]::Round(100 * $bad / $applicable, 1) } else { 0 }
        [pscustomobject]@{
            Configuration = "$($r.ConfigurationName) ($($r.ConfigurationId))"
            Applicable    = $applicable
            NonCompliant  = $bad
            Percent       = $pct
            Status        = if ($pct -gt $MaxNonCompliantPercent) { 'Fail' } else { 'Pass' }
        }
    }
    $view     = @($view)
    $failing  = @($view | Where-Object Status -eq 'Fail')
    $missing  = @($ConfigurationNamePatterns | Where-Object { $p = $_; -not ($rows | Where-Object { $_.ConfigurationName -match $p }) })
    $table    = ConvertTo-XdrgMarkdownTable -InputObject $view -Property Configuration, Applicable, NonCompliant, Percent, Status
    $note     = if ($missing.Count) { "`n`nNo knowledge base entry matched: $($missing -join ', ')." } else { '' }
    $headline = if ($failing.Count -eq 0) {
        "Every matched configuration is within the allowed $MaxNonCompliantPercent% of non-compliant devices."
    } else {
        "**$($failing.Count)** configuration(s) exceed the allowed $MaxNonCompliantPercent% of non-compliant devices."
    }
    Add-MtTestResultDetail -Result "$headline`n`n$table$note"
    return ($failing.Count -eq 0)
}
