function Test-XdrgPhishDelivered {
    [MaesterTest(
        Id = 'XDRG.MDO.002',
        Title = 'Phishing delivered to mailboxes stays within tolerance',
        Product = 'Defender for Office 365',
        Feature = 'threat-protection',
        Area = 'email-protection',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1566'),
        Control = ('xdrg:MDO-02'),
        Service = 'Graph',
        License = 'ATP_ENTERPRISE',
        Permission = 'Graph:Scope:ThreatHunting.Read.All',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Most phishing messages that may be delivered in the lookback window before the test fails.
        [ValidateRange(0, 1000000)] [int] $MaxDeliveredPhish = 10,

        # Days of mail flow to evaluate.
        [ValidateRange(1, 30)] [int] $LookbackDays = 7
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        $query = @"
EmailEvents
| where Timestamp > ago($($LookbackDays)d)
| where ThreatTypes has "Phish" and DeliveryAction == "Delivered"
| summarize Messages = count(), Recipients = dcount(RecipientEmailAddress), Senders = dcount(SenderFromDomain) by DeliveryLocation
| order by Messages desc
"@
        $rows = @(Invoke-XdrgHunting -Query $query)
        $delivered = ($rows | Measure-Object -Property Messages -Sum).Sum
        if (-not $delivered) { $delivered = 0 }

        $table = ConvertTo-XdrgMarkdownTable -InputObject $rows -Property DeliveryLocation, Messages, Recipients, Senders
        $result = "**$delivered** message(s) classified as phishing were delivered in the last $LookbackDays days. Allowed: $MaxDeliveredPhish.`n`n$table"
        Add-MtTestResultDetail -Result $result
        return ($delivered -le $MaxDeliveredPhish)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Email delivery evidence could not be collected. Check Graph permissions and Advanced Hunting availability.' -Investigate
        return $false
    }
}
