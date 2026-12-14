function Test-XdrgSecureScoreTrend {
    [MaesterTest(
        Id                 = 'XDRG.SS.002',
        Title              = 'Secure Score meets the target and has not regressed',
        Product            = 'Defender XDR',
        Feature            = 'secure-score',
        Area               = 'security-posture',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = 'None',
        Control            = ('xdrg:GOV-03'),
        Service            = 'Graph',
        Permission         = 'Graph:Scope:SecurityEvents.Read.All',
        Tag                = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Lowest acceptable Secure Score, as a percentage of the maximum.
        [ValidateRange(0, 100)] [int] $TargetPercent = 70,

        # Largest drop, in percentage points, allowed over the comparison window.
        [ValidateRange(0, 100)] [int] $MaxDropPoints = 5,

        # Days to compare against.
        [ValidateRange(2, 90)] [int] $ComparisonDays = 30
    )
    $resp = Invoke-MgGraphRequest -Method GET -OutputType Hashtable `
            -Uri "https://graph.microsoft.com/v1.0/security/secureScores?`$top=$ComparisonDays"
    $history = @($resp.value | Sort-Object { [datetime]$_.createdDateTime })
    if ($history.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Secure Score history is not available yet.'
    }

    $pct = { param($s) if ([double]$s.maxScore -gt 0) { [math]::Round(100 * [double]$s.currentScore / [double]$s.maxScore, 1) } else { 0 } }
    $now    = $history[-1]
    $then   = $history[0]
    $nowPct = & $pct $now
    $thenPct = & $pct $then
    $drop   = [math]::Round($thenPct - $nowPct, 1)

    $peers = @($now.averageComparativeScores) | Where-Object { $_.basis -in 'AllTenants', 'TotalSeats' } |
             ForEach-Object { "{0}: {1}" -f $_.basis, [math]::Round([double]$_.averageScore, 1) }

    $meetsTarget = $nowPct -ge $TargetPercent
    $noRegress   = $drop -le $MaxDropPoints
    $result = @"
| Measure | Value |
| --- | --- |
| Current score | $($now.currentScore) of $($now.maxScore) (**$nowPct%**) |
| Target | $TargetPercent% $(if ($meetsTarget) { '(met)' } else { '(**not met**)' }) |
| Score $($history.Count - 1) day(s) ago | $thenPct% |
| Change | $(-$drop) points $(if ($noRegress) { '' } else { "(**dropped more than $MaxDropPoints**)" }) |
| Comparison averages | $(@($peers) -join '; ') |
"@
    Add-MtTestResultDetail -Result $result
    return ($meetsTarget -and $noRegress)
}
