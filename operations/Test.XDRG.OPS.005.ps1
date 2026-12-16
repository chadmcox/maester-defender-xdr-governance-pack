function Get-XdrgCustomDetectionFidelityInstance {
    <#
    .SYNOPSIS
        Instance source: one instance per enabled custom detection rule, with the alerts it raised
        in the lookback window (GlobalSettings "Xdrg.DetectionLookbackDays", default 90).
    #>
    [CmdletBinding()]
    param()
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"

    $lookback = [int](Get-MtSetting -Name 'Xdrg.DetectionLookbackDays' -Default 90)
    $rules = @(Get-XdrgDetectionRule | Where-Object { [string]$_.status -eq 'enabled' })
    if ($rules.Count -eq 0) { return }
    $alerts = @(Get-XdrgCustomDetectionAlert -LookbackDays $lookback)

    foreach ($r in $rules) {
        $mine = @($alerts | Where-Object { Test-XdrgAlertFromRule -Alert $_ -Rule $r })
        [pscustomobject]@{
            Id     = ([string]$r.id -replace '[^A-Za-z0-9._-]', '-')
            Title  = "Custom detection fidelity: $($r.displayName)"
            Fields = @{ AlertsInWindow = [string]$mine.Count }
            Data   = @{ Rule = $r; Alerts = $mine; LookbackDays = $lookback }
        }
    }
}

function Test-XdrgCustomDetectionFidelity {
    [MaesterTest(
        Id = 'XDRG.OPS.005',
        Title = 'Custom detection rules are tuned: low false-positive rate, manageable volume, alerts classified',
        Product = 'Defender XDR',
        Feature = 'custom-detections',
        Area = 'threat-detection',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'None',
        Control = ('xdrg:OPS-07'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = ('Graph:Scope:CustomDetection.Read.All', 'Graph:Scope:SecurityAlert.Read.All'),
        InstanceSource = 'Get-XdrgCustomDetectionFidelityInstance',
        Tag = ('XDRG', 'DetectionReview')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The rule and its alerts, supplied by the engine.
        $Instance,

        # Highest share, in percent, of classified alerts that may be false or benign positives.
        [ValidateRange(0, 100)] [int] $MaxNoisePercent = 50,

        # Fewest classified alerts needed before the noise rate is judged.
        [ValidateRange(1, 10000)] [int] $MinClassifiedAlerts = 10,

        # Highest average number of alerts per day.
        [ValidateRange(1, 100000)] [int] $MaxAlertsPerDay = 25,

        # Highest share, in percent, of resolved alerts closed without a classification.
        [ValidateRange(0, 100)] [int] $MaxUnclassifiedResolvedPercent = 20,

        # Result for a rule that raised no alerts in the window: a silent rule may be broken or obsolete.
        [ValidateSet('Pass', 'Investigate', 'Fail')] [string] $SilentRuleResult = 'Investigate'
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }
    if ($null -eq $Instance -or $null -eq $Instance.Data) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No detection fidelity instance was supplied.'
        return
    }

    $r = $Instance.Data.Rule
    $alerts = @($Instance.Data.Alerts)
    $days = [int]$Instance.Data.LookbackDays

    if ($alerts.Count -eq 0) {
        $msg = "Rule **$($r.displayName)** raised no alerts in the last $days days. Confirm the query still matches the data it expects (for example with a simulated attack or a known test event), or retire the rule."
        switch ($SilentRuleResult) {
            'Pass' { Add-MtTestResultDetail -Result $msg; return $true }
            'Investigate' { Add-MtTestResultDetail -Result $msg -Investigate; return $false }
            default { Add-MtTestResultDetail -Result $msg; return $false }
        }
    }

    $tp = @($alerts | Where-Object { $_.classification -eq 'truePositive' }).Count
    $fp = @($alerts | Where-Object { $_.classification -eq 'falsePositive' }).Count
    $benign = @($alerts | Where-Object { $_.classification -eq 'informationalExpectedActivity' }).Count
    $resolved = @($alerts | Where-Object { $_.status -eq 'resolved' })
    $unclassRes = @($resolved | Where-Object { -not $_.classification -or $_.classification -eq 'unknown' }).Count
    $classified = $tp + $fp + $benign
    $perDay = [math]::Round($alerts.Count / [math]::Max($days, 1), 1)

    $rows = [System.Collections.Generic.List[object]]::new()
    $fail = 0

    $noisePct = if ($classified) { [math]::Round(100 * ($fp + $benign) / $classified, 1) } else { $null }
    if ($classified -ge $MinClassifiedAlerts) {
        $ok = (100 * ($fp + $benign)) -le ($MaxNoisePercent * $classified); if (-not $ok) { $fail++ }
        $rows.Add([pscustomobject]@{ Measure = 'False or benign positive rate'; Value = "$noisePct% ($($fp + $benign) of $classified classified)"; Limit = "$MaxNoisePercent%"; Result = $(if ($ok) { 'Pass' } else { '**Fail**' }) })
    }
    else {
        $rows.Add([pscustomobject]@{ Measure = 'False or benign positive rate'; Value = "Not judged: $classified classified alert(s)"; Limit = "needs $MinClassifiedAlerts"; Result = 'n/a' })
    }

    $ok = $alerts.Count -le ($MaxAlertsPerDay * [math]::Max($days, 1)); if (-not $ok) { $fail++ }
    $rows.Add([pscustomobject]@{ Measure = 'Alerts per day'; Value = "$perDay ($($alerts.Count) in $days days)"; Limit = "$MaxAlertsPerDay"; Result = $(if ($ok) { 'Pass' } else { '**Fail**' }) })

    if ($resolved.Count) {
        $ucPct = [math]::Round(100 * $unclassRes / $resolved.Count, 1)
        $ok = (100 * $unclassRes) -le ($MaxUnclassifiedResolvedPercent * $resolved.Count); if (-not $ok) { $fail++ }
        $rows.Add([pscustomobject]@{ Measure = 'Resolved without classification'; Value = "$ucPct% ($unclassRes of $($resolved.Count))"; Limit = "$MaxUnclassifiedResolvedPercent%"; Result = $(if ($ok) { 'Pass' } else { '**Fail**' }) })
    }

    $rows.Add([pscustomobject]@{ Measure = 'True positives'; Value = "$tp"; Limit = ''; Result = 'info' })

    $table = ConvertTo-XdrgMarkdownTable -InputObject $rows.ToArray() -Property Measure, Value, Limit, Result
    Add-MtTestResultDetail -Result "Rule **$($r.displayName)** - alerts in the last $days days.`n`n$table"
    return ($fail -eq 0)
}
