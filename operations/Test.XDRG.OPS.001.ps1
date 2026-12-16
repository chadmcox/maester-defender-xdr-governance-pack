function Test-XdrgIncidentTriageSla {
    [MaesterTest(
        Id = 'XDRG.OPS.001',
        Title = 'High and medium severity incidents are triaged within the SLA',
        Product = 'Defender XDR',
        Feature = 'incidents',
        Area = 'security-operations',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'None',
        Control = ('xdrg:OPS-01'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:SecurityIncident.Read.All',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Hours within which a high severity incident must be assigned or moved out of New/Active.
        [ValidateRange(1, 720)] [int] $HighSlaHours = 4,

        # Hours within which a medium severity incident must be assigned or moved out of New/Active.
        [ValidateRange(1, 720)] [int] $MediumSlaHours = 24,

        # Days of incidents to read.
        [ValidateRange(1, 180)] [int] $LookbackDays = 30
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        $since = (Get-Date).ToUniversalTime().AddDays(-$LookbackDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $incidents = @(Invoke-XdrgGraph -RelativeUri "security/incidents?`$filter=createdDateTime ge $since&`$top=50")

        $now = (Get-Date).ToUniversalTime()
        $breaches = foreach ($i in $incidents) {
            $sev = [string]$i.severity
            if ($sev -notin 'high', 'medium') { continue }
            $untriaged = ([string]$i.status -eq 'active') -and [string]::IsNullOrWhiteSpace([string]$i.assignedTo)
            if (-not $untriaged) { continue }
            $ageHours = [math]::Round(($now - ([datetime]$i.createdDateTime).ToUniversalTime()).TotalHours, 1)
            $sla = if ($sev -eq 'high') { $HighSlaHours } else { $MediumSlaHours }
            if ($ageHours -gt $sla) {
                [pscustomobject]@{
                    Incident = "[$($i.id)]($($i.incidentWebUrl)) $($i.displayName)"
                    Severity = $sev
                    AgeHours = $ageHours
                    SlaHours = $sla
                }
            }
        }
        $breaches = @($breaches | Sort-Object AgeHours -Descending)
        $table = ConvertTo-XdrgMarkdownTable -InputObject $breaches -Property Incident, Severity, AgeHours, SlaHours
        $result = "**$($breaches.Count)** high or medium incident(s) are unassigned and still Active past the triage SLA (high $HighSlaHours h, medium $MediumSlaHours h).`n`n$table"
        Add-MtTestResultDetail -Result $result
        return ($breaches.Count -eq 0)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Incident triage evidence could not be collected. Check Graph permissions and incident availability.' -Investigate
        return $false
    }
}
