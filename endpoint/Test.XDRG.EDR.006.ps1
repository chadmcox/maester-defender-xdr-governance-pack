function Test-XdrgEdrBlockAndNetworkProtection {
    [MaesterTest(
        Id = 'XDRG.EDR.006',
        Title = 'EDR in block mode and network protection are on across the fleet',
        Product = 'Defender for Endpoint',
        Feature = 'edr-block-mode',
        Area = 'endpoint-protection',
        ResourceType = 'Device',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1204', 'T1189', 'T1071'),
        Control = ('xdrg:EDR-06'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:ThreatHunting.Read.All',
        Tag = 'XDRG'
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
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        if (@($ConfigurationNamePatterns | Where-Object { $_ }).Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Set ConfigurationNamePatterns to the knowledge-base names to evaluate.'
            return
        }
        $regex = ($ConfigurationNamePatterns | Where-Object { $_ }) -join '|'
        $kqlRegex = ConvertTo-Json -InputObject "(?i)($regex)" -Compress
        $query = @"
let kb = DeviceTvmSecureConfigurationAssessmentKB
| where ConfigurationName matches regex $kqlRegex
| project ConfigurationId, ConfigurationName;
let assessed = DeviceTvmSecureConfigurationAssessment
| where ConfigurationId in (kb | project ConfigurationId)
| summarize arg_max(Timestamp, IsApplicable, IsCompliant) by DeviceId, ConfigurationId
| where IsApplicable == true
| summarize Applicable = count(), NonCompliant = countif(IsCompliant == false) by ConfigurationId;
kb
| join kind=leftouter assessed on ConfigurationId
| project ConfigurationId, ConfigurationName, Applicable = coalesce(Applicable, 0), NonCompliant = coalesce(NonCompliant, 0)
| order by NonCompliant desc
"@
        $rows = @(Invoke-XdrgHunting -Query $query)
        if ($rows.Count -eq 0) {
            Add-MtTestResultDetail -Result "No secure configuration in the Defender Vulnerability Management knowledge base matched '$regex'. Check the configuration names in **Exposure management > Recommendations** and update ``ConfigurationNamePatterns``." -Investigate
            return $false
        }

        $view = foreach ($r in $rows) {
            $applicable = [int]$r.Applicable
            $bad = [int]$r.NonCompliant
            $pct = if ($applicable -gt 0) { [math]::Round(100 * $bad / $applicable, 1) } else { 0 }
            [pscustomobject]@{
                Configuration = "$($r.ConfigurationName) ($($r.ConfigurationId))"
                Applicable    = $applicable
                NonCompliant  = $bad
                Percent       = $pct
                Status        = if ((100 * $bad) -gt ($MaxNonCompliantPercent * $applicable)) { 'Fail' } else { 'Pass' }
            }
        }
        $view = @($view)
        $failing = @($view | Where-Object Status -EQ 'Fail')
        $missing = @($ConfigurationNamePatterns | Where-Object { $p = $_; -not ($rows | Where-Object { $_.ConfigurationName -match $p }) })
        $table = ConvertTo-XdrgMarkdownTable -InputObject $view -Property Configuration, Applicable, NonCompliant, Percent, Status
        $note = if ($missing.Count) { "`n`nNo knowledge base entry matched: $($missing -join ', ')." } else { '' }
        if ($missing.Count -or @($view | Where-Object Applicable -EQ 0).Count) {
            Add-MtTestResultDetail -Result "Not every requested configuration has applicable assessment evidence.`n`n$table$note" -Investigate
            return $false
        }
        $headline = if ($failing.Count -eq 0) {
            "Every matched configuration is within the allowed $MaxNonCompliantPercent% of non-compliant devices."
        }
        else {
            "**$($failing.Count)** configuration(s) exceed the allowed $MaxNonCompliantPercent% of non-compliant devices."
        }
        Add-MtTestResultDetail -Result "$headline`n`n$table$note"
        return ($failing.Count -eq 0)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Protection configuration evidence could not be collected. Check Graph permissions, patterns and Advanced Hunting availability.' -Investigate
        return $false
    }
}
