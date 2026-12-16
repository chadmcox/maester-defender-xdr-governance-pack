function Test-XdrgCustomDetectionHealth {
    [MaesterTest(
        Id = 'XDRG.OPS.003',
        Title = 'Custom detection rules are active: none auto-disabled or left disabled',
        Product = 'Defender XDR',
        Feature = 'custom-detections',
        Area = 'threat-detection',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Control = ('xdrg:OPS-03'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:CustomDetection.Read.All',
        Tag = ('XDRG', 'DetectionReview')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days a rule may stay disabled before it should be fixed or deleted (0 turns the check off).
        [ValidateRange(0, 3650)] [int] $MaxDisabledDays = 90
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        $rules = @(Get-XdrgDetectionRule)
        if ($rules.Count -eq 0) {
            Add-MtTestResultDetail -Result 'No custom detection rules exist. Confirm that your detection engineering backlog does not need any.' -Investigate
            return $false
        }

        $now = (Get-Date).ToUniversalTime()
        $problems = foreach ($r in $rules) {
            $status = [string]$r.status
            $modified = if ($r.lastModifiedDateTime) { ([datetime]$r.lastModifiedDateTime).ToUniversalTime() } else { $null }
            $days = if ($modified) { [math]::Floor(($now - $modified).TotalDays) } else { $null }
            $issue = $null
            if ($status -eq 'autoDisabled') {
                $issue = 'Turned off by Defender after repeated failures'
            }
            elseif ($status -eq 'disabled' -and $MaxDisabledDays -gt 0 -and $days -gt $MaxDisabledDays) {
                $issue = "Disabled and unchanged for $days days"
            }
            if ($issue) {
                [pscustomobject]@{
                    Rule         = $r.displayName
                    Status       = $status
                    Issue        = $issue
                    LastModified = $r.lastModifiedDateTime
                    ModifiedBy   = $r.lastModifiedBy
                }
            }
        }
        $problems = @($problems)
        $counts = $rules | Group-Object { [string]$_.status } | ForEach-Object { "$($_.Name): $($_.Count)" }
        $table = ConvertTo-XdrgMarkdownTable -InputObject $problems -Property Rule, Status, Issue, LastModified, ModifiedBy
        $result = "**$($problems.Count)** of $($rules.Count) custom detection rule(s) need attention. Rule status: $($counts -join ', ').`n`n$table"
        Add-MtTestResultDetail -Result $result
        return ($problems.Count -eq 0)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Custom detection rule evidence could not be collected. Check CustomDetection.Read.All and API availability.' -Investigate
        return $false
    }
}
