function Test-XdrgMdiHealthIssues {
    [MaesterTest(
        Id                 = 'XDRG.MDI.001',
        Title              = 'Defender for Identity has no open health issues at or above the severity threshold',
        Product            = 'Defender for Identity',
        Feature            = 'sensor-health',
        Area               = 'identity-threat-detection',
        ResourceType       = 'Tenant',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = ('T1562.001'),
        Control            = ('xdrg:MDI-01'),
        Service            = 'Graph',
        License            = 'DEFENDER_XDR',
        Permission         = 'Graph:Scope:SecurityIdentitiesHealth.Read.All',
        Tag                = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Lowest severity of an open health issue that fails the test.
        [ValidateSet('high', 'medium', 'low')] [string] $FailAtSeverity = 'medium'
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"

    # Beta API: GET /security/identities/healthIssues
    $issues = @(Invoke-XdrgGraph -RelativeUri "security/identities/healthIssues?`$filter=status eq 'open'" -ApiVersion beta)

    $rank   = @{ low = 1; medium = 2; high = 3 }
    $open   = @($issues | Where-Object { $_.status -eq 'open' })
    $failing = @($open | Where-Object { $rank[[string]$_.severity] -ge $rank[$FailAtSeverity] })

    $view = foreach ($i in $open) {
        [pscustomobject]@{
            Severity = $i.severity
            Issue    = $i.displayName
            Type     = $i.healthIssueType
            Sensors  = (@($i.sensorDNSNames) -join ', ')
            Created  = $i.createdDateTime
        }
    }
    $table  = ConvertTo-XdrgMarkdownTable -InputObject @($view) -Property Severity, Issue, Type, Sensors, Created
    $result = "**$($failing.Count)** open health issue(s) at *$FailAtSeverity* severity or above ($($open.Count) open in total).`n`n$table"
    Add-MtTestResultDetail -Result $result
    return ($failing.Count -eq 0)
}
