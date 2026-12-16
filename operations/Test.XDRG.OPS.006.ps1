function Test-XdrgCustomDetectionInventory {
    [MaesterTest(
        Id = 'XDRG.OPS.006',
        Title = 'Custom detection inventory and MITRE ATT&CK coverage (review summary)',
        Product = 'Defender XDR',
        Feature = 'custom-detections',
        Area = 'threat-detection',
        ResourceType = 'Tenant',
        Severity = 'Info',
        Mitre = 'None',
        Control = ('xdrg:OPS-06'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:CustomDetection.Read.All',
        Tag = ('XDRG', 'DetectionReview')
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # MITRE ATT&CK tactics that should have at least one enabled custom detection.
        [string[]] $ExpectedTactics = @('InitialAccess', 'Execution', 'Persistence', 'PrivilegeEscalation', 'DefenseEvasion',
            'CredentialAccess', 'Discovery', 'LateralMovement', 'Collection', 'CommandAndControl',
            'Exfiltration', 'Impact')
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        $rules = @(Get-XdrgDetectionRule)
        if ($rules.Count -eq 0) {
            Add-MtTestResultDetail -Result 'No custom detection rules exist.' -Investigate
            return $false
        }

        $inventory = foreach ($r in $rules) {
            $freq = ConvertFrom-XdrgDuration -Value ([string]$r.schedule.frequency)
            $tactics = @($r.detectionAction.alertTemplate.tactics | Where-Object { $_ } | ForEach-Object { [string]$_.tactic }) | Select-Object -Unique
            [pscustomobject]@{
                Rule      = $r.displayName
                Status    = $r.status
                Frequency = if ($null -eq $freq) { '' } elseif ($freq.TotalSeconds -eq 0) { 'NRT' } else { $freq.ToString() }
                Severity  = $r.detectionAction.alertTemplate.severity
                Tactics   = ($tactics -join ', ')
                Actions   = ((Get-XdrgRuleAutomatedAction -Rule $r) -join ', ')
                Created   = $r.createdDateTime
                CreatedBy = $r.createdBy
            }
        }
        $inventory = @($inventory | Sort-Object Status, Rule)
        $enabled = @($inventory | Where-Object { $_.Status -eq 'enabled' })

        $covered = @{}
        foreach ($i in $enabled) { foreach ($t in ($i.Tactics -split ',\s*')) { if ($t) { $covered[$t.ToLowerInvariant()] = 1 + [int]$covered[$t.ToLowerInvariant()] } } }
        $coverage = foreach ($t in $ExpectedTactics) {
            $n = [int]$covered[$t.ToLowerInvariant()]
            [pscustomobject]@{ Tactic = $t; EnabledRules = $n; Covered = $(if ($n) { 'Yes' } else { '**No**' }) }
        }
        $gaps = @($coverage | Where-Object { $_.EnabledRules -eq 0 }).Count

        $summary = @(
            "**$($rules.Count)** custom detection rule(s): $($enabled.Count) enabled, $(@($inventory | Where-Object Status -EQ 'disabled').Count) disabled, $(@($inventory | Where-Object Status -EQ 'autoDisabled').Count) auto-disabled."
            "$(@($enabled | Where-Object Actions).Count) enabled rule(s) take automated response actions; $(@($enabled | Where-Object Frequency -EQ 'NRT').Count) run in near real time."
            "**$gaps** of $($ExpectedTactics.Count) expected MITRE ATT&CK tactics have no enabled custom detection. Built-in Defender detections also cover these tactics; use this as a prompt for detection engineering, not as a gap in protection."
        ) -join "`n`n"

        $result = "$summary`n`n#### Coverage by tactic`n`n" +
        (ConvertTo-XdrgMarkdownTable -InputObject @($coverage) -Property Tactic, EnabledRules, Covered -Top 50) +
        "`n#### Rule inventory`n`n" +
        (ConvertTo-XdrgMarkdownTable -InputObject $inventory -Property Rule, Status, Frequency, Severity, Tactics, Actions, CreatedBy -Top 200)
        Add-MtTestResultDetail -Result $result
        return $true
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Custom detection inventory could not be collected. Check CustomDetection.Read.All and API availability.' -Investigate
        return $false
    }
}
