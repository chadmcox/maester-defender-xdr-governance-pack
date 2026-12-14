function Get-XdrgTvmSecureConfiguration {
    <#
    .SYNOPSIS
        Instance source: one instance per Defender Vulnerability Management secure configuration
        that applies to at least one device.
    #>
    [CmdletBinding()]
    param()
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"

    # Categories to evaluate. Override with GlobalSettings "Xdrg.TvmCategories" in maester-config.json.
    $categories = Get-MtSetting -Name 'Xdrg.TvmCategories' -Default @('Security controls', 'Accounts', 'OS', 'Network')
    $catList    = ($categories | ForEach-Object { '"' + ($_ -replace '"', '') + '"' }) -join ', '

    $query = @"
DeviceTvmSecureConfigurationAssessment
| where IsApplicable == 1
| summarize Applicable = dcount(DeviceId), Failing = dcountif(DeviceId, IsCompliant == 0) by ConfigurationId
| join kind=inner (
    DeviceTvmSecureConfigurationAssessmentKB
    | project ConfigurationId, ConfigurationName, ConfigurationCategory, RiskSeverity, RemediationOptions
  ) on ConfigurationId
| where ConfigurationCategory in ($catList)
| project ConfigurationId, ConfigurationName, ConfigurationCategory, RiskSeverity, RemediationOptions, Applicable, Failing
"@
    $severityMap = @{ High = 'High'; Medium = 'Medium'; Low = 'Low' }
    foreach ($row in (Invoke-XdrgHunting -Query $query)) {
        $instance = @{
            Id     = ($row.ConfigurationId -replace '[^A-Za-z0-9._-]', '-')
            Title  = "Secure configuration: $($row.ConfigurationName)"
            Fields = @{ Category = [string]$row.ConfigurationCategory; RiskSeverity = [string]$row.RiskSeverity }
            Data   = $row
        }
        if ($severityMap.ContainsKey([string]$row.RiskSeverity)) { $instance.Severity = $severityMap[[string]$row.RiskSeverity] }
        [pscustomobject]$instance
    }
}

function Test-XdrgTvmSecureConfiguration {
    [MaesterTest(
        Id                 = 'XDRG.EDR.003',
        Title              = 'Defender Vulnerability Management secure configurations are met across the fleet',
        Product            = 'Defender for Endpoint',
        Feature            = 'vulnerability-management',
        Area               = 'secure-configuration',
        ResourceType       = 'Device',
        Severity           = 'Medium',
        UserImpact         = 'Medium',
        ImplementationCost = 'Medium',
        Mitre              = 'None',
        Control            = ('xdrg:EDR-03'),
        Service            = 'Graph',
        License            = 'DEFENDER_XDR',
        Permission         = 'Graph:Scope:ThreatHunting.Read.All',
        InstanceSource     = 'Get-XdrgTvmSecureConfiguration',
        Tag                = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The secure configuration to evaluate, supplied by the engine.
        $Instance,

        # Highest share of applicable devices, in percent, that may fail a configuration.
        [ValidateRange(0, 100)] [int] $MaxFailingPercent = 5
    )
    $d   = $Instance.Data
    $pct = if ($d.Applicable) { [math]::Round(100 * $d.Failing / $d.Applicable, 1) } else { 0 }

    Add-MtTestResultDetail -Result ("**{0}** of {1} applicable devices ({2}%) fail this configuration. Allowed: {3}%.`n`nCategory: {4}. Risk: {5}.`n`nRemediation: {6}" -f `
        $d.Failing, $d.Applicable, $pct, $MaxFailingPercent, $d.ConfigurationCategory, $d.RiskSeverity, $d.RemediationOptions)
    return ($pct -le $MaxFailingPercent)
}
