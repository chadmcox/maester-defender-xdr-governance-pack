function Test-XdrgSecureScoreTrend {
    [MaesterTest(
        Id = 'XDRG.SS.002',
        Title = 'Secure Score meets the target and has not regressed',
        Product = 'Defender XDR',
        Feature = 'secure-score',
        Area = 'security-posture',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Control = ('xdrg:GOV-03'),
        Service = 'Graph',
        Permission = 'Graph:Scope:SecurityEvents.Read.All',
        Tag = 'XDRG'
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
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }
    try {
        $since = (Get-Date).ToUniversalTime().AddDays(-$ComparisonDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $history = @(Invoke-XdrgGraph -RelativeUri "security/secureScores?`$filter=createdDateTime ge $since&`$top=$ComparisonDays" | Sort-Object { [datetime]$_.createdDateTime })
        if ($history.Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Secure Score history is not available yet.'
            return
        }

        if (@($history | Where-Object { [double]$_.maxScore -le 0 }).Count) {
            Add-MtTestResultDetail -Result 'Secure Score history contains a snapshot without a positive maximum score; the percentage cannot be evaluated.' -Investigate
            return $false
        }
        $pct = { param($s) 100 * [double]$s.currentScore / [double]$s.maxScore }
        $now = $history[-1]
        $then = $history[0]
        $currentPercent = & $pct $now
        $previousPercent = & $pct $then
        $nowPct = [math]::Round($currentPercent, 1)
        $thenPct = [math]::Round($previousPercent, 1)
        $drop = [math]::Round($previousPercent - $currentPercent, 1)

        $peers = @($now.averageComparativeScores) | Where-Object { $_.basis -in 'AllTenants', 'TotalSeats' } |
            ForEach-Object { "{0}: {1}" -f $_.basis, [math]::Round([double]$_.averageScore, 1) }

        $meetsTarget = $currentPercent -ge $TargetPercent
        $noRegress = ($previousPercent - $currentPercent) -le $MaxDropPoints
        $result = @"
| Measure | Value |
| --- | --- |
| Current score | $($now.currentScore) of $($now.maxScore) (**$nowPct%**) |
| Target | $TargetPercent% $(if ($meetsTarget) { '(met)' } else { '(**not met**)' }) |
| Score on $(([datetime]$then.createdDateTime).ToString('yyyy-MM-dd')) | $thenPct% |
| Change | $(-$drop) points $(if ($noRegress) { '' } else { "(**dropped more than $MaxDropPoints**)" }) |
| Comparison averages | $(@($peers) -join '; ') |
"@
        Add-MtTestResultDetail -Result $result
        return ($meetsTarget -and $noRegress)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Secure Score history could not be collected. Check SecurityEvents.Read.All and API availability.' -Investigate
        return $false
    }
}
