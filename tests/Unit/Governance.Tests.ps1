[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', 'verdictCases', Justification = 'Pester consumes these cases across discovery and run scopes.')]
[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', 'connectionCases', Justification = 'Pester consumes these cases across discovery and run scopes.')]
[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', 'apiCases', Justification = 'Pester consumes these cases across discovery and run scopes.')]
[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', 'providerCases', Justification = 'Pester consumes these cases across discovery and run scopes.')]
[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', 'roundingCases', Justification = 'Pester consumes these cases across discovery and run scopes.')]
param()

BeforeDiscovery {
    $ids = @(
        'EDR.001', 'EDR.002', 'EDR.003', 'EDR.004', 'EDR.005', 'EDR.006', 'TVM.001',
        'MDO.001', 'MDO.002', 'MDI.001', 'MDI.002', 'MDCA.001', 'GOV.001', 'GOV.002',
        'LOG.001', 'OPS.001', 'OPS.002', 'OPS.003', 'OPS.004', 'OPS.005', 'OPS.006',
        'OPS.007', 'SS.001', 'SS.002'
    )
    $verdictCases = foreach ($id in $ids) {
        foreach ($state in 'Pass', 'Fail', 'Empty') {
            if ($id -eq 'OPS.006' -and $state -eq 'Fail') { continue }
            @{ Id = "XDRG.$id"; State = $state }
        }
    }
    $connectionCases = $ids | ForEach-Object { @{ Id = "XDRG.$_" } }
    $apiCases = $ids | Where-Object { $_ -notin 'EDR.003', 'OPS.005', 'SS.001' } | ForEach-Object { @{ Id = "XDRG.$_" } }
    $providerCases = @(
        @{ Id = 'XDRG.EDR.003'; Provider = 'Get-XdrgTvmSecureConfiguration' }
        @{ Id = 'XDRG.OPS.004'; Provider = 'Get-XdrgCustomDetectionReviewInstance' }
        @{ Id = 'XDRG.OPS.005'; Provider = 'Get-XdrgCustomDetectionFidelityInstance' }
        @{ Id = 'XDRG.SS.001'; Provider = 'Get-XdrgSecureScoreControl' }
    )
    $roundingCases = foreach ($id in 'EDR.001', 'EDR.002', 'EDR.003', 'EDR.006', 'OPS.005', 'OPS.007') {
        foreach ($boundary in 'Exact', 'FractionalBreach') {
            @{ Id = "XDRG.$id"; Boundary = $boundary }
        }
    }
}

BeforeAll {
    . "$PSScriptRoot\..\Support\Offline.ps1"
    $script:root = (Resolve-Path "$PSScriptRoot\..\..").Path
    $script:commands = @{}
    foreach ($file in Get-ChildItem $script:root -Filter 'Test.XDRG.*.ps1' -Recurse) {
        . $file.FullName
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
        $function = $ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -like 'Test-*' }
        $script:commands[($file.BaseName -replace '^Test\.', '')] = $function.Name
    }
}

Describe 'Offline governance verdicts at external API boundaries' {
    BeforeEach {
        $script:details = [System.Collections.Generic.List[object]]::new()
        $script:apiFailure = $false
        $script:disconnected = $false
        Mock Get-MgContext { if (-not $script:disconnected) { @{ TenantId = 'offline-tenant'; Account = 'offline'; AuthType = 'AppOnly' } } }
        Mock Get-AzContext { if (-not $script:disconnected) { @{ Subscription = @{ Id = 'sub-1' }; Account = @{ Id = 'offline' } } } }
        Mock Get-ConnectionInformation { if (-not $script:disconnected) { [pscustomobject]@{ State = 'Connected'; TokenStatus = 'Active'; ConnectionId = 'offline' } } }
        Mock Add-MtTestResultDetail {
            $script:details.Add(@{ Result = $Result; Investigate = [bool]$Investigate; SkippedBecause = $SkippedBecause; SkippedCustomReason = $SkippedCustomReason })
        }
        Mock Get-MtSetting { $Default }
        Mock Invoke-MgGraphRequest {
            if ($script:apiFailure) { throw 'Offline simulated Graph 503' }
            if ($Uri -match 'runHuntingQuery') {
                ($Body | ConvertFrom-Json).Query | Should -Not -BeNullOrEmpty
                return @{ results = $script:case.Hunting; schema = @(@{ name = 'OfflineFixture'; type = 'String' }) }
            }
            if ($Uri -match '/users/') {
                if (-not $script:case.User) { throw 'ResourceNotFound: group is not a user' }
                return $script:case.User
            }
            $rows = switch -Regex ($Uri) {
                '/secureScores\?' { $script:case.History; break }
                '/roleDefinitions' { $script:case.Definitions; break }
                '/roleAssignments' { $script:case.Assignments; break }
                '/uploadedStreams/[^/]+/' { $script:case.Apps; break }
                '/uploadedStreams' { $script:case.Streams; break }
                '/alerts_v2' {
                    if ($script:case.Arguments.Instance -and $script:case.Arguments.Instance.Data.ContainsKey('Alerts')) { $script:case.Apps }
                    else { $script:case.Collection }
                    break
                }
                default { $script:case.Collection }
            }
            return @{ value = @($rows) }
        }
        Mock Invoke-MtGraphRequest {
            if ($script:apiFailure) { throw 'Offline simulated Graph 503' }
            if ($RelativeUri -like 'users/*') { return $script:case.User }
            $script:case.Assignments
        }
        Mock Get-EOPProtectionPolicyRule { if ($script:apiFailure) { throw 'Offline simulated Exchange failure' }; $script:case.Exchange }
        Mock Get-ATPProtectionPolicyRule { if ($script:apiFailure) { throw 'Offline simulated Exchange failure' }; $script:case.Exchange }
        Mock Invoke-AzRestMethod {
            if ($script:apiFailure) { throw 'Offline simulated ARM 503' }
            $body = switch -Regex ($Path) {
                '/onboardingStates/' { @{ name = 'default' }; break }
                '/dataConnectors\?' {
                    $state = if ($script:case.ArmConnectorEnabled) { 'enabled' } else { 'disabled' }
                    @{ value = @(@{ kind = 'MicrosoftThreatProtection'; properties = @{ dataTypes = @{ alerts = @{ state = $state }; incidents = @{ state = $state } } } }) }
                    break
                }
                '/tables/' { @{ properties = @{ plan = 'Analytics'; retentionInDays = $script:case.ArmRetention; totalRetentionInDays = $script:case.ArmRetention } }; break }
                default { @{ name = 'sentinel'; properties = @{ retentionInDays = 90 } } }
            }
            @{ StatusCode = $script:case.ArmStatus; Content = ($body | ConvertTo-Json -Depth 10) }
        }
    }

    It '<Id> <State> produces exactly one verdict (or a Custom skip)' -ForEach $verdictCases {
        $script:case = New-XdrgOfflineCase -Id $Id -State $State
        $arguments = $script:case.Arguments
        $output = @(& $script:commands[$Id] @arguments)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected $script:case.Expected
        if ($State -ne 'Empty') {
            $script:details[0].Result | Should -Match $script:case.Evidence
        }
        if ($State -eq 'Fail' -and $Id -notin 'XDRG.EDR.003', 'XDRG.SS.001') {
            $script:details[0].Result | Should -Match '\|.+\|' -Because 'failed rows must be visible in evidence'
        }
    }

    It '<Id> skips without output when the required connection is absent' -ForEach $connectionCases {
        $script:case = New-XdrgOfflineCase -Id $Id -State Pass
        $script:disconnected = $true
        $arguments = $script:case.Arguments
        $output = @(& $script:commands[$Id] @arguments)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Skip
        Should -Invoke Invoke-MgGraphRequest -Times 0
        Should -Invoke Invoke-MtGraphRequest -Times 0
        Should -Invoke Invoke-AzRestMethod -Times 0
        Should -Invoke Get-EOPProtectionPolicyRule -Times 0
        Should -Invoke Get-ATPProtectionPolicyRule -Times 0
    }

    It '<Id> reports API failure as Investigate, never a clean pass' -ForEach $apiCases {
        $script:case = New-XdrgOfflineCase -Id $Id -State Pass
        $script:apiFailure = $true
        $arguments = $script:case.Arguments
        $output = @(& $script:commands[$Id] @arguments)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Investigate
    }

    It '<Provider> emits a real data-driven instance with stable fields' -ForEach $providerCases {
        $script:case = New-XdrgOfflineCase -Id $Id -State Pass
        $instances = @(& $Provider)
        $instances.Count | Should -Be 1
        $instances[0].Id | Should -Match '^[A-Za-z0-9._-]+$'
        $instances[0].Title | Should -Not -BeNullOrEmpty
        $instances[0].Data | Should -Not -BeNullOrEmpty
        $instances[0].Fields | Should -Not -BeNullOrEmpty
        $script:details.Count | Should -Be 0
        $output = @(& $script:commands[$Id] -Instance $instances[0])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Pass
        if ($Id -eq 'XDRG.EDR.003') {
            $instances[0].Fields.ConfigurationImpact | Should -Be 8.5
            $instances[0].PSObject.Properties.Name | Should -Not -Contain 'Severity'
        }
        if ($Id -eq 'XDRG.OPS.004') { $instances[0].Fields.AutomatedActions | Should -Be 'Yes' }
        if ($Id -eq 'XDRG.OPS.005') { $instances[0].Fields.AlertsInWindow | Should -Be '10' }
        if ($Id -eq 'XDRG.SS.001') { $instances[0].Data.Score | Should -Be 10 }
    }

    It '<Provider> emits no fabricated instances for an empty API collection' -ForEach $providerCases {
        $script:case = New-XdrgOfflineCase -Id $Id -State Empty
        @(& $Provider).Count | Should -Be 0
    }

    It '<Provider> propagates API errors so Maester records an Error' -ForEach $providerCases {
        $script:case = New-XdrgOfflineCase -Id $Id -State Pass
        $script:apiFailure = $true
        { & $Provider } | Should -Throw '*Offline simulated*'
    }

    It 'OPS.006 remains informational even when expected tactics are uncovered' {
        $script:case = New-XdrgOfflineCase -Id XDRG.OPS.006 -State Fail
        $output = @(Test-XdrgCustomDetectionInventory -ExpectedTactics @('Execution', 'Impact'))
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Pass
        $script:details[0].Result | Should -Match '\| Impact \| 0 \| \*\*No\*\* \|'
        $script:details[0].Result | Should -Match 'Rule inventory'
    }

    It 'OPS.005 supports all explicit silent-rule policies' {
        foreach ($policy in 'Pass', 'Fail', 'Investigate') {
            $script:details.Clear()
            $script:case = New-XdrgOfflineCase -Id XDRG.OPS.005 -State Empty
            $output = @(Test-XdrgCustomDetectionFidelity -Instance $script:case.Arguments.Instance -SilentRuleResult $policy)
            Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected $policy
        }
    }

    It 'SS.001 skips accepted risk with an explicit reason and no verdict' {
        $script:case = New-XdrgOfflineCase -Id XDRG.SS.001 -State Pass
        $script:case.Arguments.Instance.Data.Profile.controlStateUpdates = @(@{ state = 'Ignored'; updatedBy = 'risk@contoso.com'; updatedDateTime = (Get-Date).ToString('o'); comment = 'Risk register EX-42' })
        $output = @(Test-XdrgSecureScoreControl -Instance $script:case.Arguments.Instance)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Skip
        $script:details[0].SkippedCustomReason | Should -Match 'EX-42'
    }

    It 'SS.001 skips controls without a measured score rather than passing null as zero' {
        $script:case = New-XdrgOfflineCase -Id XDRG.SS.001 -State Pass
        $script:case.Arguments.Instance.Data.Score = $null
        $output = @(Test-XdrgSecureScoreControl -Instance $script:case.Arguments.Instance)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Skip
    }

    It 'LOG.001 fails when ARM reports that the workspace does not exist' {
        $script:case = New-XdrgOfflineCase -Id XDRG.LOG.001 -State Pass
        $script:case.ArmStatus = 404
        $arguments = $script:case.Arguments
        $output = @(Test-XdrgSiemRetention @arguments)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Fail
        $script:details[0].Result | Should -Match 'not found'
    }

    It '<Id> skips missing instance data without manufacturing a verdict' -ForEach $providerCases {
        $script:case = New-XdrgOfflineCase -Id $Id -State Pass
        $output = @(& $script:commands[$Id] -Instance ([pscustomobject]@{}))
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Skip
        Should -Invoke Invoke-MgGraphRequest -Times 0
    }

    It 'EDR.004 excludes explicitly accepted audit action types' {
        $script:case = New-XdrgOfflineCase -Id XDRG.EDR.004 -State Fail
        $output = @(& $script:commands['XDRG.EDR.004'] -ExcludedAuditActionTypes @('AsrOfficeChildProcessAudited'))
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Pass
    }

    It 'EDR.006 investigates incomplete configuration evidence: <Scenario>' -ForEach @(
        @{ Scenario = 'missing knowledge-base entry' }
        @{ Scenario = 'no applicable assessments' }
    ) {
        $script:case = New-XdrgOfflineCase -Id XDRG.EDR.006 -State Pass
        if ($Scenario -eq 'missing knowledge-base entry') { $script:case.Hunting = @($script:case.Hunting[0]) }
        else { $script:case.Hunting[0].Applicable = 0 }
        $output = @(& $script:commands['XDRG.EDR.006'])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Investigate
        $script:details[0].Result | Should -Match '\| Configuration \|'
    }

    It 'MDO.001 requires both protection layers, not just EOP' {
        $script:case = New-XdrgOfflineCase -Id XDRG.MDO.001 -State Pass
        Mock Get-ATPProtectionPolicyRule { @() }
        $output = @(& $script:commands['XDRG.MDO.001'])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Fail
        $script:details[0].Result | Should -Match 'Defender for Office 365'
    }

    It 'MDI.002 honors exclusions and configured server discovery without endpoint queries' {
        $script:case = New-XdrgOfflineCase -Id XDRG.MDI.002 -State Pass
        $output = @(& $script:commands['XDRG.MDI.002'] -DiscoverFromEndpoints $false -IdentityServers @('DC01.contoso.com', 'retired.contoso.com') -ExcludedServers @('RETIRED'))
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Pass
        $script:details[0].Result | Should -Match 'DC01.contoso.com'
        $script:details[0].Result | Should -Not -Match 'No sensor'
        Should -Invoke Invoke-MgGraphRequest -Times 0 -ParameterFilter { $Uri -like '*runHuntingQuery' }
    }

    It 'MDCA.001 investigates unreadable discovery instead of silently passing connectors' {
        $script:case = New-XdrgOfflineCase -Id XDRG.MDCA.001 -State Pass
        Mock Invoke-MgGraphRequest { throw 'Discovery forbidden' } -ParameterFilter { $Uri -like '*uploadedStreams*' }
        $output = @(& $script:commands['XDRG.MDCA.001'])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Investigate
    }

    It 'GOV.001 expands principals using the OData query parameter' {
        $script:case = New-XdrgOfflineCase -Id XDRG.GOV.001 -State Pass
        $null = & $script:commands['XDRG.GOV.001']
        Should -Invoke Invoke-MtGraphRequest -Times 1 -Exactly -ParameterFilter {
            $RelativeUri -eq 'roleManagement/directory/roleAssignments' -and
            $QueryParameters['$expand'] -eq 'principal' -and
            $Filter -match '194ae4cb-b126-40b2-bd5b-6091b380977d'
        }
    }

    It 'GOV.002 investigates untyped principals instead of assuming they are groups' {
        $script:case = New-XdrgOfflineCase -Id XDRG.GOV.002 -State Pass
        $script:case.Assignments[0].principals[0].Remove('@odata.type')
        $output = @(& $script:commands['XDRG.GOV.002'])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Investigate
        Should -Invoke Invoke-MgGraphRequest -Times 0 -ParameterFilter { $Uri -like '*/users/*' }
    }

    It 'OPS.003 catches long-disabled rules but allows the explicit age-check opt-out' {
        $script:case = New-XdrgOfflineCase -Id XDRG.OPS.003 -State Pass
        $script:case.Collection[0].status = 'disabled'
        $script:case.Collection[0].lastModifiedDateTime = (Get-Date).AddDays(-100).ToString('o')
        $output = @(& $script:commands['XDRG.OPS.003'])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Fail
        $script:details.Clear()
        $output = @(& $script:commands['XDRG.OPS.003'] -MaxDisabledDays 0)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Pass
    }

    It 'OPS.004 applies the shorter review interval to automated response rules' {
        $script:case = New-XdrgOfflineCase -Id XDRG.OPS.004 -State Pass
        $rule = $script:case.Arguments.Instance.Data.Rule
        $rule.description = 'Owner: owner@contoso.com'
        $rule.lastModifiedDateTime = (Get-Date).AddDays(-100).ToString('o')
        $output = @(& $script:commands['XDRG.OPS.004'] -Instance $script:case.Arguments.Instance)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Fail
        $script:details[0].Result | Should -Match 'Reviewed within 90 days'
        $script:details.Clear()
        $script:case.Arguments.Instance.Data.Actions = @()
        $output = @(& $script:commands['XDRG.OPS.004'] -Instance $script:case.Arguments.Instance)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Pass
    }

    It 'OPS.005 flags resolved but unclassified alerts independently of noise' {
        $script:case = New-XdrgOfflineCase -Id XDRG.OPS.005 -State Pass
        foreach ($alert in $script:case.Arguments.Instance.Data.Alerts) { $alert.classification = 'unknown' }
        $output = @(& $script:commands['XDRG.OPS.005'] -Instance $script:case.Arguments.Instance)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Fail
        $script:details[0].Result | Should -Match 'Not judged: 0 classified'
        $script:details[0].Result | Should -Match 'Resolved without classification'
    }

    It 'OPS.007 ignores resolved alerts for pending age but still applies remediation-rate targets' {
        $script:case = New-XdrgOfflineCase -Id XDRG.OPS.007 -State Fail
        $script:case.Collection[0].status = 'resolved'
        $output = @(& $script:commands['XDRG.OPS.007'])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Pass
        $script:details.Clear()
        $output = @(& $script:commands['XDRG.OPS.007'] -MinRemediatedPercent 100)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Fail
    }

    It 'SS.002 fails score regression even above target, and target shortfall without regression' {
        $script:case = New-XdrgOfflineCase -Id XDRG.SS.002 -State Pass
        $script:case.History[0].currentScore = 90
        $output = @(& $script:commands['XDRG.SS.002'])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Fail
        $script:details[0].Result | Should -Match 'dropped more than 5'
        $script:details.Clear()
        $script:case.History[0].currentScore = 60
        $script:case.History[1].currentScore = 60
        $output = @(& $script:commands['XDRG.SS.002'])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Fail
        $script:details[0].Result | Should -Match 'not met'
        $script:details[0].Result | Should -Not -Match 'dropped more'
    }

    It 'custom detection providers exclude disabled rules without hiding active rules' {
        $script:case = New-XdrgOfflineCase -Id XDRG.OPS.005 -State Pass
        $disabled = @{ id = 'disabled-1'; status = 'disabled'; displayName = 'Retired detection' }
        $script:case.Collection += $disabled
        @(Get-XdrgCustomDetectionReviewInstance).Count | Should -Be 1
        @(Get-XdrgCustomDetectionFidelityInstance).Count | Should -Be 1
    }

    It 'Secure Score provider filters deprecated controls and configured services' {
        $script:case = New-XdrgOfflineCase -Id XDRG.SS.001 -State Pass
        $script:case.Collection += @{ id = 'old'; title = 'Retired'; deprecated = $true; service = 'MDATP' }
        $script:case.Collection += @{ id = 'mail'; title = 'Mail control'; deprecated = $false; service = 'MDO' }
        Mock Get-MtSetting { @('MDATP') } -ParameterFilter { $Name -eq 'Xdrg.SecureScoreServices' }
        $instances = @(Get-XdrgSecureScoreControl)
        $instances.Count | Should -Be 1
        $instances[0].Data.Profile.id | Should -Be 'control/1'
    }

    It '<Id> evaluates raw counts at the <Boundary> threshold, not rounded evidence percentages' -ForEach $roundingCases {
        $script:case = New-XdrgOfflineCase -Id $Id -State Pass
        $breach = $Boundary -eq 'FractionalBreach'
        switch ($Id) {
            'XDRG.EDR.001' {
                $total = if ($breach) { 1025 } else { 1000 }
                $bad = if ($breach) { 21 } else { 20 }
                $script:case.Hunting = @(1..$total | ForEach-Object {
                    @{ DeviceName = "pc$_"; OSPlatform = 'Windows11'; SensorHealthState = if ($_ -le $bad) { 'Inactive' } else { 'Active' } }
                })
            }
            'XDRG.EDR.002' {
                $total = if ($breach) { 1010 } else { 1000 }
                $bad = if ($breach) { 51 } else { 50 }
                $script:case.Hunting = @(1..$total | ForEach-Object {
                    @{ DeviceName = "pc$_"; OSPlatform = 'Windows11'; OnboardingStatus = if ($_ -le $bad) { 'Can be onboarded' } else { 'Onboarded' } }
                })
            }
            'XDRG.EDR.003' {
                $script:case.Arguments.Instance.Data.Applicable = if ($breach) { 1010 } else { 1000 }
                $script:case.Arguments.Instance.Data.Failing = if ($breach) { 51 } else { 50 }
            }
            'XDRG.EDR.006' {
                $script:case.Hunting[0].Applicable = if ($breach) { 1025 } else { 1000 }
                $script:case.Hunting[0].NonCompliant = if ($breach) { 21 } else { 20 }
            }
            'XDRG.OPS.005' {
                $total = if ($breach) { 2001 } else { 2000 }
                $bad = if ($breach) { 1001 } else { 1000 }
                $script:case.Arguments.Instance.Data.LookbackDays = 90
                $script:case.Arguments.Instance.Data.Alerts = @(1..$total | ForEach-Object {
                    @{ classification = if ($_ -le $bad) { 'falsePositive' } else { 'truePositive' }; status = 'resolved' }
                })
            }
            'XDRG.OPS.007' {
                $total = if ($breach) { 2001 } else { 2000 }
                $script:case.Arguments.MinRemediatedPercent = 50
                $script:case.Collection = @(1..$total | ForEach-Object {
                    @{ title = "Alert $_"; status = 'resolved'; evidence = @(@{
                        '@odata.type' = '#microsoft.graph.security.fileEvidence'
                        fileDetails = @{ fileName = 'example.exe' }; verdict = 'malicious'
                        remediationStatus = if ($_ -le 1000) { 'remediated' } else { 'pendingApproval' }
                    }) }
                })
            }
        }
        $arguments = $script:case.Arguments
        $output = @(& $script:commands[$Id] @arguments)
        $expected = if ($breach) { 'Fail' } else { 'Pass' }
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected $expected
    }

    It 'MDI.002 investigates sensors without an expected server inventory' {
        $script:case = New-XdrgOfflineCase -Id XDRG.MDI.002 -State Pass
        $script:case.Hunting = @()
        $output = @(& $script:commands['XDRG.MDI.002'] -DiscoverFromEndpoints $false)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Investigate
    }

    It 'MDI.002 does not count a <Status> sensor as running coverage' -ForEach @(
        @{ Status = 'starting' }
        @{ Status = 'onboarding' }
    ) {
        $script:case = New-XdrgOfflineCase -Id XDRG.MDI.002 -State Pass
        $script:case.Collection[0].serviceStatus = $Status
        $output = @(& $script:commands['XDRG.MDI.002'])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Fail
        $script:details[0].Result | Should -Match "Sensor $Status"
    }

    It 'SS.002 investigates a snapshot with an invalid maximum score' {
        $script:case = New-XdrgOfflineCase -Id XDRG.SS.002 -State Pass
        $script:case.History[0].maxScore = 0
        $output = @(& $script:commands['XDRG.SS.002'])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Investigate
    }

    It 'SS.002 fails a fractional <Measure> breach even when evidence rounds to the allowed threshold' -ForEach @(
        @{ Measure = 'target'; PreviousScore = 6999; CurrentScore = 6999; Evidence = 'not met' }
        @{ Measure = 'regression'; PreviousScore = 8001; CurrentScore = 7500; Evidence = 'dropped more than 5' }
    ) {
        $script:case = New-XdrgOfflineCase -Id XDRG.SS.002 -State Pass
        $script:case.History[0].maxScore = 10000
        $script:case.History[0].currentScore = $PreviousScore
        $script:case.History[1].maxScore = 10000
        $script:case.History[1].currentScore = $CurrentScore
        $output = @(& $script:commands['XDRG.SS.002'])
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Fail
        $script:details[0].Result | Should -Match $Evidence
    }

    It 'LOG.001 fails when the XDR connector exists but all data types are disabled' {
        $script:case = New-XdrgOfflineCase -Id XDRG.LOG.001 -State Pass
        $script:case.ArmConnectorEnabled = $false
        $arguments = $script:case.Arguments
        $output = @(& $script:commands['XDRG.LOG.001'] @arguments)
        Assert-XdrgOfflineResult -Output $output -Details $script:details.ToArray() -Expected Fail
        $script:details[0].Result | Should -Match 'none reported'
        $script:details[0].Result | Should -Match 'Defender XDR connector'
    }

    It 'EDR.003 escapes configured category values in the actual hunting query' {
        $script:case = New-XdrgOfflineCase -Id XDRG.EDR.003 -State Pass
        Mock Get-MtSetting { @('Security "controls"', 'OS\Network') } -ParameterFilter { $Name -eq 'Xdrg.TvmCategories' }
        $instances = @(Get-XdrgTvmSecureConfiguration)
        $instances.Count | Should -Be 1
        Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter {
            $query = ($Body | ConvertFrom-Json).Query
            $Uri -like '*runHuntingQuery' -and
            $query.Contains('ConfigurationCategory in ("Security \"controls\"", "OS\\Network")') -and
            $query -match 'ConfigurationImpact' -and $query -notmatch 'RiskSeverity'
        }
    }
}
