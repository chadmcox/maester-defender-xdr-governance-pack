function Test-XdrgAsrBlockMode {
    [MaesterTest(
        Id = 'XDRG.EDR.004',
        Title = 'Attack surface reduction rules run in block mode, not audit',
        Product = 'Defender for Endpoint',
        Feature = 'attack-surface-reduction',
        Area = 'endpoint-protection',
        ResourceType = 'Device',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = ('T1204', 'T1059', 'T1566.001'),
        Control = ('xdrg:EDR-04'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:ThreatHunting.Read.All',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # ASR audit ActionType names (for example AsrPsexecWmiChildProcessAudited) that are accepted in audit mode.
        [string[]] $ExcludedAuditActionTypes = @(),

        # Most devices on which an ASR rule may report audit events before the test fails.
        [ValidateRange(0, 100000)] [int] $MaxAuditDevices = 0,

        # Days of events to evaluate.
        [ValidateRange(1, 30)] [int] $LookbackDays = 7
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        $query = @"
DeviceEvents
| where Timestamp > ago($($LookbackDays)d)
| where ActionType startswith "Asr"
| extend Mode = iff(ActionType endswith "Audited", "Audit", iff(ActionType endswith "Blocked", "Block", "Other"))
| summarize Events = count() by DeviceId, ActionType, Mode
| summarize Devices = count(), Events = sum(Events) by ActionType, Mode
| order by Mode asc, Devices desc
"@
        $rows = @(Invoke-XdrgHunting -Query $query)
        $audit = @($rows | Where-Object { $_.Mode -eq 'Audit' -and $_.ActionType -notin $ExcludedAuditActionTypes })
        $over = @($audit | Where-Object { [int]$_.Devices -gt $MaxAuditDevices })

        if (@($rows).Count -eq 0) {
            Add-MtTestResultDetail -Result "No attack surface reduction events were recorded in the last $LookbackDays days. This can mean the rules are not configured at all; confirm in the ASR rules report." -Investigate
            return $false
        }

        $table = ConvertTo-XdrgMarkdownTable -InputObject @($rows) -Property ActionType, Mode, Devices, Events
        $result = if ($over.Count -eq 0) {
            "No ASR rule is running in audit mode beyond the allowed $MaxAuditDevices device(s).`n`n$table"
        }
        else {
            "**$($over.Count)** ASR rule(s) are still in audit mode on more than $MaxAuditDevices device(s).`n`n$table"
        }
        Add-MtTestResultDetail -Result $result
        return ($over.Count -eq 0)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'ASR evidence could not be collected. Check Graph permissions and Advanced Hunting availability.' -Investigate
        return $false
    }
}
