function Test-XdrgCustomDetectionHealth {
    [MaesterTest(
        Id                 = 'XDRG.OPS.003',
        Title              = 'Enabled custom detection rules run without failures',
        Product            = 'Defender XDR',
        Feature            = 'custom-detections',
        Area               = 'threat-detection',
        ResourceType       = 'Tenant',
        Severity           = 'Medium',
        UserImpact         = 'Low',
        ImplementationCost = 'Low',
        Mitre              = 'None',
        Control            = ('xdrg:OPS-03'),
        Service            = 'Graph',
        License            = 'DEFENDER_XDR',
        Permission         = 'Graph:Scope:CustomDetection.Read.All',
        Tag                = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Fail when an enabled rule has not run for more than this many hours (0 turns the check off).
        [ValidateRange(0, 2160)] [int] $MaxHoursSinceLastRun = 48
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"

    # Beta API: GET /security/rules/detectionRules
    $rules   = @(Invoke-XdrgGraph -RelativeUri 'security/rules/detectionRules' -ApiVersion beta)
    $enabled = @($rules | Where-Object { $_.isEnabled })
    if ($rules.Count -eq 0) {
        Add-MtTestResultDetail -Result 'No custom detection rules exist. Consider whether your detection engineering backlog needs any.' -Investigate
        return $null
    }

    $now = (Get-Date).ToUniversalTime()
    $problems = foreach ($r in $enabled) {
        $run     = $r.lastRunDetails
        $status  = [string]$run.status
        $lastRun = if ($run.lastRunDateTime) { ([datetime]$run.lastRunDateTime).ToUniversalTime() } else { $null }
        $stale   = $MaxHoursSinceLastRun -gt 0 -and $lastRun -and (($now - $lastRun).TotalHours -gt $MaxHoursSinceLastRun)
        if ($status -eq 'failed' -or $stale) {
            [pscustomobject]@{
                Rule          = $r.displayName
                Status        = $status
                FailureReason = $run.failureReason
                LastRun       = $run.lastRunDateTime
                Frequency     = $r.schedule.period
                CreatedBy     = $r.createdBy
            }
        }
    }
    $problems = @($problems)
    $table    = ConvertTo-XdrgMarkdownTable -InputObject $problems -Property Rule, Status, FailureReason, LastRun, Frequency, CreatedBy
    $result   = "**$($problems.Count)** of $($enabled.Count) enabled custom detection rule(s) failed on their last run or have not run within $MaxHoursSinceLastRun hours. $($rules.Count - $enabled.Count) rule(s) are disabled.`n`n$table"
    Add-MtTestResultDetail -Result $result
    return ($problems.Count -eq 0)
}
