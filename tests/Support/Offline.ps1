# These stubs let Pester mock optional SDKs without installing them or connecting.
Import-Module Maester -MinimumVersion 3.0.0 -ErrorAction Stop
Import-Module Pester -RequiredVersion 5.7.1 -ErrorAction Stop

if (-not (Get-Command Invoke-MgGraphRequest -ErrorAction SilentlyContinue)) {
    function global:Invoke-MgGraphRequest {
        [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Offline stub must expose the SDK parameters so Pester can bind API-boundary mocks.')]
        [CmdletBinding()] param($Method, $Uri, $Body, $ContentType, $OutputType)
        throw 'Unmocked Graph request in offline test.'
    }
}
if (-not (Get-Command Get-MgContext -ErrorAction SilentlyContinue)) {
    function global:Get-MgContext { [CmdletBinding()] param() throw 'Unmocked Graph context.' }
}
if (-not (Get-Command Invoke-AzRestMethod -ErrorAction SilentlyContinue)) {
    function global:Invoke-AzRestMethod {
        [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Offline stub must expose the SDK parameters so Pester can bind API-boundary mocks.')]
        [CmdletBinding()] param($Method, $Path)
        throw 'Unmocked ARM request in offline test.'
    }
}
if (-not (Get-Command Get-AzContext -ErrorAction SilentlyContinue)) {
    function global:Get-AzContext { [CmdletBinding()] param() throw 'Unmocked Azure context.' }
}
if (-not (Get-Command Get-ConnectionInformation -ErrorAction SilentlyContinue)) {
    function global:Get-ConnectionInformation { [CmdletBinding()] param() throw 'Unmocked Exchange context.' }
}
if (-not (Get-Command Get-EOPProtectionPolicyRule -ErrorAction SilentlyContinue)) {
    function global:Get-EOPProtectionPolicyRule { [CmdletBinding()] param() throw 'Unmocked EOP request.' }
}
if (-not (Get-Command Get-ATPProtectionPolicyRule -ErrorAction SilentlyContinue)) {
    function global:Get-ATPProtectionPolicyRule { [CmdletBinding()] param() throw 'Unmocked ATP request.' }
}

function Assert-XdrgOfflineResult {
    param([object[]] $Output, [object[]] $Details, [string] $Expected)
    $Details.Count | Should -Be 1
    if ($Expected -eq 'Skip') {
        $Output.Count | Should -Be 0
        $Details[0].SkippedBecause | Should -Be 'Custom'
        $Details[0].SkippedCustomReason | Should -Not -BeNullOrEmpty
        return
    }
    $Output.Count | Should -Be 1 -Because 'success output must contain only the verdict, not helper/API output'
    $Output[0] | Should -BeOfType ([bool])
    $Output[0] | Should -Be ($Expected -eq 'Pass')
    $Details[0].Result | Should -Not -BeNullOrEmpty
    [bool]$Details[0].Investigate | Should -Be ($Expected -eq 'Investigate')
    $Details[0].SkippedBecause | Should -BeNullOrEmpty
}

function New-XdrgOfflineCase {
    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Constructs an in-memory test fixture only; no external state is changed.')]
    param([string] $Id, [ValidateSet('Pass', 'Fail', 'Empty')] [string] $State)
    $bad = $State -eq 'Fail'
    $empty = $State -eq 'Empty'
    $now = (Get-Date).ToUniversalTime()
    $c = @{
        Arguments = @{}; Hunting = @(); Collection = @(); History = @(); Exchange = @()
        Definitions = @(); Assignments = @(); Streams = @(); Apps = @()
        User = @{ id = 'user-1'; accountEnabled = $true; userPrincipalName = 'owner@contoso.com' }
        Expected = if ($bad) { 'Fail' } else { 'Pass' }
        Evidence = ''
        Workspace = '/subscriptions/sub-1/resourceGroups/secops/providers/Microsoft.OperationalInsights/workspaces/sentinel'
        ArmStatus = 200
        ArmConnectorEnabled = $true
        ArmRetention = if ($bad) { 30 } else { 365 }
    }
    $rule = @{
        id = 'rule/1'; displayName = 'Suspicious PowerShell'; status = if ($bad) { 'autoDisabled' } else { 'enabled' }
        description = "Detect encoded PowerShell.`nOwner: owner@contoso.com`nReviewed: $($now.ToString('yyyy-MM-dd'))"
        lastModifiedDateTime = $now.AddDays(-1).ToString('o'); createdDateTime = $now.AddDays(-30).ToString('o')
        createdBy = 'engineer@contoso.com'; lastModifiedBy = 'owner@contoso.com'
        schedule = @{ frequency = 'PT1H' }
        detectionAction = @{
            alertTemplate = @{
                title = 'Suspicious {{DeviceName}}'; severity = 'high'; recommendedActions = 'Investigate the process tree.'
                tactics = @(@{ tactic = 'Execution'; techniques = @(@{ technique = 'T1059'; subTechniques = @('T1059.001') }) })
            }
            automatedActions = @{ isolateDevices = @(@{ identifier = 'deviceId' }) }
        }
    }
    switch ($Id) {
        'XDRG.EDR.001' {
            $c.Hunting = @(@{ DeviceName = 'pc01.contoso.com'; OSPlatform = 'Windows11'; SensorHealthState = if ($bad) { 'Inactive' } else { 'Active' }; LastSeen = $now })
            $c.Evidence = 'onboarded devices'
            if ($empty) { $c.Expected = 'Skip' }
        }
        'XDRG.EDR.002' {
            $c.Hunting = @(@{ DeviceName = 'pc01'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; OnboardingStatus = if ($bad) { 'Can be onboarded' } else { 'Onboarded' }; LastSeen = $now })
            $c.Evidence = 'onboardable devices'
            if ($empty) { $c.Expected = 'Skip' }
        }
        'XDRG.EDR.003' {
            $d = @{ ConfigurationId = 'scid/001'; ConfigurationName = 'Enable firewall'; ConfigurationCategory = 'Security controls'; ConfigurationImpact = 8.5; RemediationOptions = 'Enable firewall in Intune.'; Applicable = 100; Failing = if ($bad) { 6 } else { 5 } }
            $c.Hunting = @($d)
            $c.Arguments.Instance = [pscustomobject]@{ Data = $d }
            $c.Evidence = 'applicable devices'
            if ($empty) { $c.Arguments.Instance = $null; $c.Expected = 'Skip' }
        }
        'XDRG.EDR.004' {
            $c.Hunting = @(@{ ActionType = if ($bad) { 'AsrOfficeChildProcessAudited' } else { 'AsrOfficeChildProcessBlocked' }; Mode = if ($bad) { 'Audit' } else { 'Block' }; Devices = 2; Events = 12 })
            $c.Evidence = 'ASR rule'
            if ($empty) { $c.Expected = 'Investigate' }
        }
        'XDRG.EDR.005' {
            $c.Hunting = @(@{ DeviceName = 'pc01'; OSPlatform = 'Windows11'; IsCompliant = if ($bad) { 0 } else { 1 }; LastAssessed = $now })
            $c.Evidence = 'tamper protection'
            if ($empty) { $c.Expected = 'Skip' }
        }
        'XDRG.EDR.006' {
            $c.Hunting = @(
                @{ ConfigurationId = 'scid-2'; ConfigurationName = 'EDR in block mode'; Applicable = 100; NonCompliant = if ($bad) { 3 } else { 2 } }
                @{ ConfigurationId = 'scid-3'; ConfigurationName = 'network protection'; Applicable = 100; NonCompliant = 0 }
            )
            $c.Evidence = 'configuration'
            if ($empty) { $c.Expected = 'Investigate' }
        }
        'XDRG.TVM.001' {
            $c.Hunting = @(@{ CveId = 'CVE-2026-1234'; CvssScore = 9.8; PublishedDate = $now.AddDays(-60); Devices = 3; Software = @('Example Browser'); ExposedDevices = if ($bad) { 3 } else { 0 } })
            $c.Evidence = 'critical, exploitable'
        }
        'XDRG.MDO.001' {
            $c.Exchange = @(@{ Name = 'Standard Preset Security Policy'; Identity = 'Standard Preset Security Policy'; State = if ($bad) { 'Disabled' } else { 'Enabled' }; RecipientDomainIs = @('contoso.com') })
            $c.Evidence = 'preset'
            if ($empty) { $c.Expected = 'Fail' }
        }
        'XDRG.MDO.002' {
            $c.Hunting = @(@{ DeliveryLocation = 'Inbox/Folder'; Messages = if ($bad) { 11 } else { 10 }; Recipients = 4; Senders = 2 })
            $c.Evidence = 'phishing'
        }
        'XDRG.MDI.001' {
            $c.Collection = @(@{ status = 'open'; severity = if ($bad) { 'high' } else { 'low' }; displayName = 'Sensor communication'; healthIssueType = 'sensor'; sensorDNSNames = @('dc01.contoso.com'); createdDateTime = $now })
            $c.Evidence = 'open health issue'
        }
        'XDRG.MDI.002' {
            $c.Collection = @(@{ displayName = 'DC01'; domainName = 'contoso.com'; serviceStatus = if ($bad) { 'stopped' } else { 'running' }; sensorType = 'domainController'; healthStatus = 'healthy'; version = '3.0' })
            $c.Hunting = @(@{ DeviceName = 'dc01.contoso.com'; Roles = @('Domain controller') })
            $c.Evidence = 'identity server'
            if ($empty) { $c.Expected = 'Investigate' }
        }
        'XDRG.MDCA.001' {
            $c.Arguments.RequiredApps = @('Microsoft Teams')
            $c.Hunting = if ($bad) { @(@{ Application = 'Unrelated app'; Events = 5; LastSeen = $now }) } else { @(@{ Application = 'Microsoft Teams'; Events = 50; LastSeen = $now }) }
            $c.Streams = @(@{ id = 'stream-1'; displayName = 'Endpoint discovery' })
            $c.Apps = @(@{ id = 'app-1' })
            $c.Evidence = 'app connector'
            if ($empty) { $c.Expected = 'Fail' }
        }
        'XDRG.GOV.001' {
            $n = if ($bad) { 5 } else { 4 }
            $c.Assignments = @(1..$n | ForEach-Object { @{ principal = @{ displayName = "Analyst $_"; '@odata.type' = '#microsoft.graph.user'; userPrincipalName = "analyst$_@contoso.com" }; directoryScopeId = '/' } })
            $c.Evidence = 'Security Administrator'
        }
        'XDRG.GOV.002' {
            $c.Definitions = @(@{ id = 'role-1'; displayName = 'Security analysts'; isBuiltIn = $false; rolePermissions = @(@{ allowedResourceActions = @('read') }) })
            $c.Assignments = @(@{ displayName = 'Analyst assignment'; roleDefinitionId = 'role-1'; principalIds = @('principal-1'); principals = @(@{ id = 'principal-1'; '@odata.type' = if ($bad) { '#microsoft.graph.user' } else { '#microsoft.graph.group' }; userPrincipalName = if ($bad) { 'analyst@contoso.com' } else { '' } }); appScopeIds = @('/'); directoryScopeIds = @() })
            $c.Evidence = 'unified RBAC'
            if ($empty) { $c.Expected = 'Fail' }
        }
        'XDRG.LOG.001' {
            $c.Arguments = @{ WorkspaceResourceId = $c.Workspace; RequiredTables = @('SecurityIncident') }
            $c.Evidence = 'workspace'
            if ($empty) { $c.Arguments.WorkspaceResourceId = ''; $c.Expected = 'Skip' }
        }
        'XDRG.OPS.001' {
            $c.Collection = @(@{ id = 'incident-1'; displayName = 'Suspicious execution'; incidentWebUrl = 'https://security.microsoft.com/incidents/1'; severity = 'high'; status = 'active'; assignedTo = if ($bad) { '' } else { 'analyst@contoso.com' }; createdDateTime = $now.AddHours(-48).ToString('o') })
            $c.Evidence = 'triage SLA'
        }
        'XDRG.OPS.002' {
            $c.Collection = @(@{ id = 'incident-1'; displayName = 'Suspicious execution'; incidentWebUrl = 'https://security.microsoft.com/incidents/1'; severity = 'high'; status = if ($bad) { 'active' } else { 'resolved' }; assignedTo = 'analyst@contoso.com'; createdDateTime = $now.AddDays(-10).ToString('o') })
            $c.Evidence = 'resolution SLA'
        }
        'XDRG.OPS.003' {
            $c.Collection = @($rule)
            $c.Evidence = 'custom detection rule'
            if ($empty) { $c.Expected = 'Investigate' }
        }
        'XDRG.OPS.004' {
            if ($bad) { $rule.description = ''; $rule.lastModifiedDateTime = $now.AddDays(-400).ToString('o') }
            $c.Collection = @($rule)
            $c.Arguments.Instance = [pscustomobject]@{ Data = @{ Rule = $rule; Actions = @('isolateDevices') } }
            $c.Evidence = 'check\(s\) failed'
            if ($empty) { $c.Arguments.Instance = $null; $c.Expected = 'Skip' }
        }
        'XDRG.OPS.005' {
            $alerts = @(1..10 | ForEach-Object { @{ detectorId = 'rule/1'; title = 'Suspicious pc01'; classification = if ($bad) { 'falsePositive' } else { 'truePositive' }; status = 'resolved' } })
            $c.Collection = @($rule)
            $c.Apps = $alerts
            $c.Arguments.Instance = [pscustomobject]@{ Data = @{ Rule = $rule; Alerts = if ($empty) { @() } else { $alerts }; LookbackDays = 30 } }
            $c.Evidence = 'alerts in the last'
            if ($empty) { $c.Expected = 'Investigate' }
        }
        'XDRG.OPS.006' {
            $c.Collection = @($rule)
            $c.Expected = 'Pass'
            $c.Evidence = 'Coverage by tactic'
            if ($empty) { $c.Expected = 'Investigate' }
        }
        'XDRG.OPS.007' {
            $c.Collection = @(@{ title = 'Malicious executable'; severity = 'high'; serviceSource = 'microsoftDefenderForEndpoint'; status = 'new'; createdDateTime = $now.AddDays(-3).ToString('o'); alertWebUrl = 'https://security.microsoft.com/alerts/1'; evidence = @(@{ '@odata.type' = '#microsoft.graph.security.fileEvidence'; fileDetails = @{ fileName = 'bad.exe' }; verdict = 'malicious'; remediationStatus = if ($bad) { 'pendingApproval' } else { 'remediated' } }) })
            $c.Evidence = 'malicious'
        }
        'XDRG.SS.001' {
            $p = @{ id = 'control/1'; title = 'Enable endpoint protection'; maxScore = 10; service = 'MDATP'; controlCategory = 'Device'; tier = 'Core'; deprecated = $false; remediation = '<p>Enable protection.</p>'; controlStateUpdates = @() }
            $c.Collection = @($p)
            $c.History = @(@{
                id = '00000000-0000-0000-0000-000000000001'
                createdDateTime = $now.ToString('o')
                currentScore = 10
                maxScore = 10
                controlScores = @(@{ controlName = 'control/1'; controlCategory = 'Device'; score = 10 })
            })
            $c.Arguments.Instance = [pscustomobject]@{ Data = @{ Profile = $p; Score = if ($bad) { 9 } else { 10 } } }
            $c.Evidence = 'Score'
            if ($empty) { $c.Arguments.Instance = $null; $c.Expected = 'Skip' }
        }
        'XDRG.SS.002' {
            $c.History = @(
                @{ currentScore = 80; maxScore = 100; createdDateTime = $now.AddDays(-29).ToString('o') }
                @{ currentScore = if ($bad) { 60 } else { 75 }; maxScore = 100; createdDateTime = $now.ToString('o'); averageComparativeScores = @(@{ basis = 'AllTenants'; averageScore = 55 }) }
            )
            $c.Evidence = 'Current score'
            if ($empty) { $c.Expected = 'Skip' }
        }
        default { throw "No offline fixture defined for $Id" }
    }
    if ($empty) {
        foreach ($key in 'Hunting', 'Collection', 'History', 'Exchange', 'Definitions', 'Assignments', 'Streams', 'Apps') { $c[$key] = @() }
    }
    return $c
}
