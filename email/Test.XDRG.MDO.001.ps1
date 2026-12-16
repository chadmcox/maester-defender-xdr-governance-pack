function Test-XdrgMdoPresetSecurityPolicy {
    [MaesterTest(
        Id = 'XDRG.MDO.001',
        Title = 'Standard or Strict preset security policies are enabled for Exchange Online Protection and Defender for Office 365',
        Product = 'Defender for Office 365',
        Feature = 'preset-security-policies',
        Area = 'email-protection',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1566', 'T1566.001', 'T1566.002'),
        Control = ('xdrg:MDO-01'),
        Service = 'ExchangeOnline',
        License = 'ATP_ENTERPRISE',
        Permission = ('ExchangeOnline:Cmdlet:Get-EOPProtectionPolicyRule', 'ExchangeOnline:Cmdlet:Get-ATPProtectionPolicyRule'),
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection ExchangeOnline)) { return }

    try {
        $presetNames = @('Standard Preset Security Policy', 'Strict Preset Security Policy')
        $rows = [System.Collections.Generic.List[object]]::new()

        foreach ($layer in 'EOP', 'ATP') {
            $rules = if ($layer -eq 'EOP') { @(Get-EOPProtectionPolicyRule -ErrorAction Stop) } else { @(Get-ATPProtectionPolicyRule -ErrorAction Stop) }
            foreach ($name in $presetNames) {
                $r = $rules | Where-Object { $_.Name -eq $name -or $_.Identity -eq $name } | Select-Object -First 1
                $scope = if ($r) {
                    @(
                        if ($r.SentTo) { 'Users: ' + (@($r.SentTo) -join ', ') }
                        if ($r.SentToMemberOf) { 'Groups: ' + (@($r.SentToMemberOf) -join ', ') }
                        if ($r.RecipientDomainIs) { 'Domains: ' + (@($r.RecipientDomainIs) -join ', ') }
                    ) -join '; '
                }
                else { '' }
                $rows.Add([pscustomobject]@{
                        Layer  = $layer
                        Policy = $name
                        State  = if ($r) { [string]$r.State } else { 'Not found' }
                        Scope  = if ($scope) { $scope } else { '(no conditions)' }
                    })
            }
        }

        $eopOn = @($rows | Where-Object { $_.Layer -eq 'EOP' -and $_.State -eq 'Enabled' }).Count -gt 0
        $atpOn = @($rows | Where-Object { $_.Layer -eq 'ATP' -and $_.State -eq 'Enabled' }).Count -gt 0
        $passed = $eopOn -and $atpOn

        $table = ConvertTo-XdrgMarkdownTable -InputObject $rows.ToArray() -Property Layer, Policy, State, Scope
        $result = if ($passed) {
            "Standard or Strict preset protection is enabled for both Exchange Online Protection and Defender for Office 365. Confirm the scope below covers all recipients.`n`n$table"
        }
        else {
            "Preset protection is not enabled for: **$(@(if (-not $eopOn) { 'Exchange Online Protection' }; if (-not $atpOn) { 'Defender for Office 365' }) -join ' and ')**.`n`n$table"
        }
        Add-MtTestResultDetail -Result $result
        return $passed
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Preset policy evidence could not be collected. Check the Exchange Online connection and read permissions.' -Investigate
        return $false
    }
}
