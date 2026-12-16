function Get-XdrgSecureScoreControl {
    <#
    .SYNOPSIS
        Instance source: one instance per Microsoft Secure Score control profile.
    #>
    [CmdletBinding()]
    param()
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"

    # Optional filter on the profile's service (for example MDATP, MDO, Azure ATP, MCAS).
    # Set GlobalSettings "Xdrg.SecureScoreServices" to limit the family; empty means all.
    $services = @(Get-MtSetting -Name 'Xdrg.SecureScoreServices' -Default @())
    $map = Get-XdrgSecureScoreMap

    $profiles = @(Invoke-XdrgGraph -RelativeUri 'security/secureScoreControlProfiles')
    $latest = Invoke-XdrgGraph -RelativeUri 'security/secureScores?$top=1' | Sort-Object { [datetime]$_.createdDateTime } -Descending | Select-Object -First 1
    $scores = @{}
    foreach ($c in @($latest.controlScores)) { $scores[[string]$c.controlName] = $c }

    foreach ($p in $profiles) {
        if ($p.deprecated) { continue }
        if ($services.Count -and ([string]$p.service -notin $services)) { continue }
        $cs = $scores[[string]$p.id]
        $instance = @{
            Id     = ([string]$p.id -replace '[^A-Za-z0-9._-]', '-')
            Title  = "Secure Score: $($p.title)"
            Fields = @{ Service = [string]$p.service; Category = [string]$p.controlCategory; Tier = [string]$p.tier }
            Data   = @{ Profile = $p; Score = if ($cs) { [double]$cs.score } else { $null } }
        }
        if ($map.ContainsKey([string]$p.id)) { $instance.Control = $map[[string]$p.id] }
        [pscustomobject]$instance
    }
}

function Test-XdrgSecureScoreControl {
    [MaesterTest(
        Id = 'XDRG.SS.001',
        Title = 'Secure Score recommendations are implemented or formally risk-accepted',
        Product = 'Defender XDR',
        Feature = 'secure-score',
        Area = 'security-posture',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = 'None',
        Control = ('xdrg:GOV-02'),
        Service = 'Graph',
        Permission = 'Graph:Scope:SecurityEvents.Read.All',
        InstanceSource = 'Get-XdrgSecureScoreControl',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # The Secure Score control to evaluate, supplied by the engine.
        $Instance,

        # Treat controls marked 'Resolved through third party' or 'Risk accepted' as skipped (true) or failed (false).
        [bool] $SkipAcceptedControls = $true
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }
    if ($null -eq $Instance -or $null -eq $Instance.Data) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No Secure Score instance was supplied.'
        return
    }
    $p = $Instance.Data.Profile
    $score = $Instance.Data.Score
    $last = @($p.controlStateUpdates) | Where-Object { $_ } | Sort-Object { $_.updatedDateTime } | Select-Object -Last 1
    $state = if ($last) { [string]$last.state } else { 'Default' }

    if ($SkipAcceptedControls -and $state -in 'Ignored', 'ThirdParty') {
        $label = if ($state -eq 'Ignored') { 'Risk accepted' } else { 'Resolved through third party' }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason ("Marked '{0}' in Secure Score by {1} on {2}. Reason: {3}. Confirm it is in the exceptions register." -f `
                $label, $last.updatedBy, $last.updatedDateTime, $(if ($last.comment) { $last.comment } else { '(none given)' }))
        return
    }

    if ($null -eq $score) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No score is available for this control in the latest Secure Score snapshot.'
        return
    }

    $passed = $score -ge [double]$p.maxScore
    $remediation = ([string]$p.remediation) -replace '<[^>]+>', ' ' -replace '\s{2,}', ' '
    $result = "Score **{0}** of {1}. Service: {2}. Category: {3}.`n`n**Remediation:** {4}`n`n[Open in Secure Score](https://security.microsoft.com/securescore?viewid=actions)" -f `
        $score, $p.maxScore, $p.service, $p.controlCategory, $remediation.Trim()
    Add-MtTestResultDetail -Result $result
    return $passed
}
