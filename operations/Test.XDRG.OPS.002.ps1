function Test-XdrgIncidentResolutionSla {
    [MaesterTest(
        Id = 'XDRG.OPS.002',
        Title = 'Open incidents are resolved within the SLA',
        Product = 'Defender XDR',
        Feature = 'incidents',
        Area = 'security-operations',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'None',
        Control = ('xdrg:OPS-02'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:SecurityIncident.Read.All',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days within which a high severity incident must be resolved.
        [ValidateRange(1, 365)] [int] $HighSlaDays = 3,

        # Days within which a medium severity incident must be resolved.
        [ValidateRange(1, 365)] [int] $MediumSlaDays = 7,

        # Days within which a low or informational incident must be resolved.
        [ValidateRange(1, 365)] [int] $LowSlaDays = 30,

        # Days of incidents to read.
        [ValidateRange(1, 180)] [int] $LookbackDays = 90
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        $since = (Get-Date).ToUniversalTime().AddDays(-$LookbackDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $incidents = @(Invoke-XdrgGraph -RelativeUri "security/incidents?`$filter=createdDateTime ge $since&`$top=50")

        $now = (Get-Date).ToUniversalTime()
        $open = @($incidents | Where-Object { [string]$_.status -notin 'resolved', 'redirected' })
        $breaches = foreach ($i in $open) {
            $sla = switch ([string]$i.severity) { 'high' { $HighSlaDays } 'medium' { $MediumSlaDays } default { $LowSlaDays } }
            $age = [math]::Round(($now - ([datetime]$i.createdDateTime).ToUniversalTime()).TotalDays, 1)
            if ($age -gt $sla) {
                [pscustomobject]@{
                    Incident   = "[$($i.id)]($($i.incidentWebUrl)) $($i.displayName)"
                    Severity   = $i.severity
                    Status     = $i.status
                    AssignedTo = $i.assignedTo
                    AgeDays    = $age
                    SlaDays    = $sla
                }
            }
        }
        $breaches = @($breaches | Sort-Object AgeDays -Descending)
        $table = ConvertTo-XdrgMarkdownTable -InputObject $breaches -Property Incident, Severity, Status, AssignedTo, AgeDays, SlaDays
        $result = "**$($breaches.Count)** of $($open.Count) open incident(s) are past the resolution SLA (high $HighSlaDays d, medium $MediumSlaDays d, low $LowSlaDays d).`n`n$table"
        Add-MtTestResultDetail -Result $result
        return ($breaches.Count -eq 0)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Incident resolution evidence could not be collected. Check Graph permissions and incident availability.' -Investigate
        return $false
    }
}
