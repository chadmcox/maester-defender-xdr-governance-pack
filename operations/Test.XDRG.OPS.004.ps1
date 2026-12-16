function Get-XdrgCustomDetectionReviewInstance {
    <#
    .SYNOPSIS
        Instance source: one instance per custom detection rule that is enabled or auto-disabled.
        Disabled rules are covered by XDRG.OPS.003.
    #>
    [CmdletBinding()]
    param()
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"

    foreach ($r in (Get-XdrgDetectionRule)) {
        if ([string]$r.status -eq 'disabled') { continue }
        $actions = @(Get-XdrgRuleAutomatedAction -Rule $r)
        $instance = @{
            Id     = ([string]$r.id -replace '[^A-Za-z0-9._-]', '-')
            Title  = "Custom detection review: $($r.displayName)"
            Fields = @{
                Status           = [string]$r.status
                AutomatedActions = if ($actions.Count) { 'Yes' } else { 'No' }
                AlertSeverity    = [string]$r.detectionAction.alertTemplate.severity
            }
            Data   = @{ Rule = $r; Actions = $actions }
        }
        if ($actions.Count) { $instance.Severity = 'High' }
        [pscustomobject]$instance
    }
}

function Test-XdrgCustomDetectionReview {
    [MaesterTest(
        Id = 'XDRG.OPS.004',
        Title = 'Custom detection rules are documented, owned and reviewed on schedule',
        Product = 'Defender XDR',
        Feature = 'custom-detections',
        Area = 'threat-detection',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'None',
        Control = ('xdrg:OPS-06'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = ('Graph:Scope:CustomDetection.Read.All', 'Graph:Scope:User.Read.All'),
        InstanceSource = 'Get-XdrgCustomDetectionReviewInstance',
        Tag = ('XDRG', 'DetectionReview')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The rule to review, supplied by the engine.
        $Instance,

        # Days between reviews for a rule that only raises alerts.
        [ValidateRange(1, 3650)] [int] $ReviewIntervalDays = 180,

        # Days between reviews for a rule that takes automated response actions (isolate, disable user, delete email ...).
        [ValidateRange(1, 3650)] [int] $HighImpactReviewIntervalDays = 90,

        # Regular expression that finds the owner in the rule description; the owner is the 'owner' group.
        [string] $OwnerPattern = '(?im)^\s*Owner\s*:\s*(?<owner>\S+)',

        # Regular expression that finds the last review date (yyyy-MM-dd) in the rule description; the date is the 'date' group.
        [string] $ReviewedPattern = '(?im)^\s*Reviewed\s*:\s*(?<date>\d{4}-\d{2}-\d{2})',

        # Require MITRE ATT&CK tactics and techniques on the alert template.
        [bool] $RequireMitre = $true,

        # Require recommended actions on the alert template.
        [bool] $RequireRecommendedActions = $true,

        # Check that an owner written as a user principal name is an enabled account.
        [bool] $CheckOwnerAccount = $true
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }
    if ($null -eq $Instance -or $null -eq $Instance.Data) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No detection rule instance was supplied.'
        return
    }

    try {
        $r = $Instance.Data.Rule
        $actions = @($Instance.Data.Actions)
        $template = $r.detectionAction.alertTemplate
        $desc = [string]$r.description
        $now = (Get-Date).ToUniversalTime()
        $checks = [System.Collections.Generic.List[object]]::new()
        $add = { param($Check, $Ok, $Detail) $checks.Add([pscustomobject]@{ Check = $Check; Result = $(if ($Ok) { 'Pass' } else { '**Fail**' }); Detail = $Detail }) }

        # 1. Description
        & $add 'Rule has a description' (-not [string]::IsNullOrWhiteSpace($desc)) $(if ($desc) { 'Present' } else { 'Empty' })

        # 2. Owner
        $owner = $null
        $m = [regex]::Match($desc, $OwnerPattern)
        if ($m.Success) { $owner = $m.Groups['owner'].Value.Trim().TrimEnd('.', ',', ';') }
        & $add 'Rule has a named owner' ([bool]$owner) $(if ($owner) { $owner } else { "No owner found. Add a line 'Owner: name@contoso.com' to the description." })

        if ($owner -and $CheckOwnerAccount -and $owner -like '*@*') {
            $user = $null
            $user = Invoke-MtGraphRequest -RelativeUri "users/$([uri]::EscapeDataString($owner))" -Select id, accountEnabled -ErrorAction Stop
            $ok = $user -and $user.accountEnabled
            & $add 'Owner account is active' $ok $(if (-not $user) { 'Not found in the directory' } elseif (-not $user.accountEnabled) { 'Account is disabled' } else { 'Enabled' })
        }

        # 3. Review age
        $interval = if ($actions.Count) { $HighImpactReviewIntervalDays } else { $ReviewIntervalDays }
        $dates = @()
        if ($r.lastModifiedDateTime) { $dates += ([datetime]$r.lastModifiedDateTime).ToUniversalTime() }
        $rm = [regex]::Match($desc, $ReviewedPattern)
        if ($rm.Success) {
            $dates += [datetime]::ParseExact($rm.Groups['date'].Value, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture)
        }
        $lastReview = $dates | Sort-Object -Descending | Select-Object -First 1
        $age = if ($lastReview) { [math]::Floor(($now - $lastReview).TotalDays) } else { $null }
        & $add "Reviewed within $interval days" ($null -ne $age -and $age -le $interval) $(if ($null -eq $age) { 'No review or change date' } else { "Last reviewed or changed $age day(s) ago ($($lastReview.ToString('yyyy-MM-dd')))" })

        # 4. Alert template quality
        if ($RequireMitre) {
            $tech = @(Get-XdrgRuleTechnique -Rule $r)
            & $add 'Alert maps to MITRE ATT&CK' ($tech.Count -gt 0) $(if ($tech.Count) { $tech -join ', ' } else { 'No tactics or techniques' })
        }
        if ($RequireRecommendedActions) {
            $ra = [string]$template.recommendedActions
            & $add 'Alert has recommended actions' (-not [string]::IsNullOrWhiteSpace($ra)) $(if ($ra) { 'Present' } else { 'Empty' })
        }

        # 5. Automated actions need a severity that gets them looked at
        if ($actions.Count) {
            $sev = [string]$template.severity
            & $add 'Rule with automated actions raises medium or high alerts' ($sev -in 'medium', 'high') "Actions: $($actions -join ', '). Alert severity: $sev"
        }

        $freq = ConvertFrom-XdrgDuration -Value ([string]$r.schedule.frequency)
        $freqTxt = if ($null -eq $freq) { 'unknown' } elseif ($freq.TotalSeconds -eq 0) { 'near real-time' } else { "every $($freq.ToString())" }
        $failed = @($checks | Where-Object { $_.Result -ne 'Pass' })
        $table = ConvertTo-XdrgMarkdownTable -InputObject $checks.ToArray() -Property Check, Result, Detail -Top 50
        $header = "Rule **$($r.displayName)** ($([string]$r.status), runs $freqTxt, created by $($r.createdBy), last changed by $($r.lastModifiedBy)). **$($failed.Count)** check(s) failed."
        Add-MtTestResultDetail -Result "$header`n`n$table"
        return ($failed.Count -eq 0)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Detection review evidence could not be evaluated. Check owner lookup permissions and the rule description review date.' -Investigate
        return $false
    }
}
