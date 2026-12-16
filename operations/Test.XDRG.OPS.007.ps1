function Test-XdrgMaliciousEvidenceRemediated {
    [MaesterTest(
        Id = 'XDRG.OPS.007',
        Title = 'Malicious evidence is remediated automatically, not left waiting',
        Product = 'Defender XDR',
        Feature = 'automated-response',
        Area = 'incident-response',
        ResourceType = 'Alert',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Control = ('xdrg:OPS-04'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:SecurityAlert.Read.All',
        Tag = ('XDRG', 'SecOps')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days of alerts to evaluate.
        [ValidateRange(1, 90)] [int] $LookbackDays = 30,

        # Hours an open alert may hold malicious evidence that is not remediated, prevented or blocked.
        [ValidateRange(1, 720)] [int] $MaxPendingHours = 24,

        # Lowest share, in percent, of alerts with malicious evidence where every malicious item was remediated, prevented or blocked (0 turns the check off).
        [ValidateRange(0, 100)] [int] $MinRemediatedPercent = 0
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        $now = (Get-Date).ToUniversalTime()
        $since = $now.AddDays(-$LookbackDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $alerts = @(Invoke-XdrgGraph -RelativeUri "security/alerts_v2?`$filter=createdDateTime ge $since&`$top=500" -MaxPages 20)

        $done = @('remediated', 'prevented', 'blocked')
        $withBad = 0
        $clean = 0
        $pending = foreach ($a in $alerts) {
            $mal = @($a.evidence | Where-Object { [string]$_.verdict -eq 'malicious' })
            if ($mal.Count -eq 0) { continue }
            $withBad++
            $open = @($mal | Where-Object { [string]$_.remediationStatus -notin $done })
            if ($open.Count -eq 0) { $clean++; continue }
            if ([string]$a.status -eq 'resolved') { continue }
            $age = [math]::Floor(($now - ([datetime]$a.createdDateTime).ToUniversalTime()).TotalHours)
            if ($age -le $MaxPendingHours) { continue }
            $names = foreach ($e in ($open | Select-Object -First 3)) { $n = Get-XdrgEvidenceName -Evidence $e; "$($n.Type): $($n.Name) ($($e.remediationStatus))" }
            [pscustomobject]@{
                Alert    = $a.title
                Severity = $a.severity
                Source   = $a.serviceSource
                AgeHours = $age
                Status   = $a.status
                Evidence = ($names -join '; ')
                Link     = if ($a.alertWebUrl) { "[open]($($a.alertWebUrl))" } else { '' }
            }
        }
        $pending = @($pending | Sort-Object AgeHours -Descending)

        if ($withBad -eq 0) {
            Add-MtTestResultDetail -Result "None of the $($alerts.Count) alert(s) in the last $LookbackDays days had evidence with a malicious verdict, so remediation could not be measured."
            return $true
        }

        $rate = [math]::Round(100 * $clean / $withBad, 1)
        $rateOk = ($MinRemediatedPercent -eq 0) -or ((100 * $clean) -ge ($MinRemediatedPercent * $withBad))
        $table = ConvertTo-XdrgMarkdownTable -InputObject $pending -Property Alert, Severity, Source, AgeHours, Status, Evidence, Link
        $summary = "$withBad of $($alerts.Count) alert(s) in the last $LookbackDays days held malicious evidence; in **$rate%** of them every malicious item was remediated, prevented or blocked"
        $summary += if ($MinRemediatedPercent -gt 0) { " (target $MinRemediatedPercent%)." } else { '.' }
        $result = if ($pending.Count -eq 0) {
            "$summary No open alert has held unremediated malicious evidence for more than $MaxPendingHours hours."
        }
        else {
            "$summary **$($pending.Count)** open alert(s) have held unremediated malicious evidence for more than $MaxPendingHours hours.`n`n$table"
        }
        Add-MtTestResultDetail -Result $result
        return ($pending.Count -eq 0 -and $rateOk)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Alert remediation evidence could not be collected. Check SecurityAlert.Read.All and API availability.' -Investigate
        return $false
    }
}
