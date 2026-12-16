BeforeAll {
    . "$PSScriptRoot\..\Support\Offline.ps1"
    . "$PSScriptRoot\..\..\helpers\Xdrg.Helpers.ps1"
}

Describe 'Graph collection and hunting helpers' {
    It 'follows nextLink and streams rows, including singleton pages, without response envelopes' {
        Mock Invoke-MgGraphRequest {
            if ($Uri -like '*skiptoken*') { return @{ value = @(@{ id = 'two' }) } }
            @{ value = @(@{ id = 'one' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/security/incidents?$skiptoken=next' }
        }
        $rows = @(Invoke-XdrgGraph -RelativeUri security/incidents)
        $rows.Count | Should -Be 2
        $rows.id | Should -Be @('one', 'two')
        $rows[0] | Should -Not -BeOfType ([array])
        Should -Invoke Invoke-MgGraphRequest -Times 2 -Exactly
        Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'GET' -and $OutputType -eq 'Hashtable' -and $Uri -like '*skiptoken*'
        }
    }

    It 'emits zero objects for an empty collection' {
        Mock Invoke-MgGraphRequest { @{ value = @() } }
        @(Invoke-XdrgGraph -RelativeUri security/incidents).Count | Should -Be 0
    }

    It 'retains a singleton resource response without treating its properties as rows' {
        Mock Invoke-MgGraphRequest { @{ id = 'resource-1'; displayName = 'Example' } }
        $rows = @(Invoke-XdrgGraph -RelativeUri security/example)
        $rows.Count | Should -Be 1
        $rows[0].id | Should -Be 'resource-1'
    }

    It 'throws rather than presenting a partial collection as complete at MaxPages' {
        Mock Invoke-MgGraphRequest {
            @{ value = @(@{ id = 'partial' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/security/incidents?$skiptoken=more' }
        }
        { Invoke-XdrgGraph -RelativeUri security/incidents -MaxPages 2 } | Should -Throw
        Should -Invoke Invoke-MgGraphRequest -Times 2 -Exactly
    }

    It 'allows a collection that finishes exactly on MaxPages' {
        Mock Invoke-MgGraphRequest { @{ value = @(@{ id = 'complete' }) } }
        $rows = @(Invoke-XdrgGraph -RelativeUri security/incidents -MaxPages 1)
        $rows.Count | Should -Be 1
        $rows[0].id | Should -Be 'complete'
    }

    It 'rejects a nextLink outside the trusted HTTPS Graph host: <Link>' -ForEach @(
        @{ Link = 'https://attacker.example/security/incidents' }
        @{ Link = 'http://graph.microsoft.com/v1.0/security/incidents' }
        @{ Link = 'https://graph.microsoft.com.attacker.example/v1.0/security/incidents' }
        @{ Link = 'https://graph.microsoft.com@attacker.example/v1.0/security/incidents' }
    ) {
        Mock Invoke-MgGraphRequest { @{ value = @(); '@odata.nextLink' = $Link } }
        { Invoke-XdrgGraph -RelativeUri security/incidents } | Should -Throw
        Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly
    }

    It 'propagates Graph failures' {
        Mock Invoke-MgGraphRequest { throw 'Graph throttled' }
        { Invoke-XdrgGraph -RelativeUri security/incidents } | Should -Throw '*Graph throttled*'
    }

    It 'rejects a malformed Graph response instead of reporting an empty collection' {
        Mock Invoke-MgGraphRequest { $null }
        { Invoke-XdrgGraph -RelativeUri security/incidents } | Should -Throw
    }

    It 'sends hunting JSON to the supported endpoint and streams only rows' {
        Mock Invoke-MgGraphRequest { @{ results = @(@{ Devices = 3 }); schema = @(@{ name = 'Devices'; type = 'Int64' }) } }
        $query = 'DeviceInfo | summarize Devices=dcount(DeviceId)'
        $rows = @(Invoke-XdrgHunting -Query $query)
        $rows.Count | Should -Be 1
        $rows[0].Devices | Should -Be 3
        Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'POST' -and $Uri -eq 'https://graph.microsoft.com/v1.0/security/runHuntingQuery' -and
            $ContentType -eq 'application/json' -and ($Body | ConvertFrom-Json).Query -eq $query
        }
    }

    It 'emits zero objects for an empty hunting result' {
        Mock Invoke-MgGraphRequest { @{ results = @(); schema = @() } }
        @(Invoke-XdrgHunting -Query 'DeviceInfo | take 0').Count | Should -Be 0
    }

    It 'rejects a hunting response without its results/schema envelope' {
        Mock Invoke-MgGraphRequest { @{ error = @{ code = 'Forbidden' } } }
        { Invoke-XdrgHunting -Query 'DeviceInfo | take 1' } | Should -Throw
    }

    It 'rejects the hunting row ceiling instead of treating possibly truncated evidence as complete' {
        Mock Invoke-MgGraphRequest { @{ results = (@(@{ DeviceId = 'sample' }) * 100000); schema = @() } }
        { Invoke-XdrgHunting -Query 'DeviceInfo' } | Should -Throw
    }

    It 'streams detection and alert wrappers without nested or empty arrays' {
        Mock Invoke-MgGraphRequest { @{ value = @(@{ id = 'one' }) } }
        foreach ($command in 'Get-XdrgDetectionRule', 'Get-XdrgCustomDetectionAlert') {
            $rows = @(& $command)
            $rows.Count | Should -Be 1
            $rows[0] | Should -Not -BeOfType ([array])
            $rows[0].id | Should -Be 'one'
        }
    }

    It 'preserves empty detection and alert collections' {
        Mock Invoke-MgGraphRequest { @{ value = @() } }
        @(Get-XdrgDetectionRule).Count | Should -Be 0
        @(Get-XdrgCustomDetectionAlert).Count | Should -Be 0
    }
}

Describe 'Markdown evidence formatting' {
    It 'escapes pipes, flattens both newline styles, joins arrays, and emits one string' {
        $rows = @(
            @{ Name = "left|right`r`nline`nlast"; Tags = @('one', 'two') }
            [pscustomobject]@{ Name = 'object row'; Tags = @() }
        )
        $output = @(ConvertTo-XdrgMarkdownTable -InputObject $rows -Property Name, Tags)
        $output.Count | Should -Be 1
        $output[0] | Should -BeOfType ([string])
        $output[0] | Should -Match '\| Name \| Tags \|'
        $output[0] | Should -Match 'left\\\|right line last'
        $output[0] | Should -Match '\| one, two \|'
        $output[0] | Should -Match 'object row'
    }

    It 'renders empty evidence as an empty string, not an array or header' {
        $output = @(ConvertTo-XdrgMarkdownTable -InputObject @() -Property Name)
        $output.Count | Should -Be 1
        $output[0] | Should -BeExactly ''
    }

    It 'limits visible rows and discloses truncation' {
        $text = ConvertTo-XdrgMarkdownTable -InputObject @(@{ Name = 'first' }, @{ Name = 'second' }) -Property Name -Top 1
        $text | Should -Match 'first'
        $text | Should -Not -Match 'second'
        $text | Should -Match 'Showing 1 of 2'
    }
}

Describe 'Azure Resource Manager helper' {
    It 'parses one JSON response and appends the API version with <Separator>' -ForEach @(
        @{ Path = '/subscriptions/sub/resource'; Separator = '?' }
        @{ Path = '/subscriptions/sub/resource?existing=yes'; Separator = '&' }
    ) {
        Mock Invoke-AzRestMethod { @{ StatusCode = 200; Content = '{"name":"sentinel","properties":{"retentionInDays":90}}' } }
        $output = @(Invoke-XdrgArm -Path $Path -ApiVersion '2023-09-01')
        $output.Count | Should -Be 1
        $output[0].name | Should -Be 'sentinel'
        $output[0].properties.retentionInDays | Should -Be 90
        $expectedPath = "${Path}${Separator}api-version=2023-09-01"
        Should -Invoke Invoke-AzRestMethod -Times 1 -Exactly -ParameterFilter { $Method -eq 'GET' -and $Path -eq $expectedPath }
    }

    It 'returns null for a missing ARM resource' {
        Mock Invoke-AzRestMethod { @{ StatusCode = 404; Content = '{"error":{"code":"ResourceNotFound"}}' } }
        Invoke-XdrgArm -Path '/missing' -ApiVersion '2023-09-01' | Should -BeNullOrEmpty
    }

    It 'returns null when the ARM cmdlet throws an HTTP 404' {
        Mock Invoke-AzRestMethod {
            $exception = [System.Exception]::new('Not found')
            $exception | Add-Member -NotePropertyName StatusCode -NotePropertyValue 404
            throw $exception
        }
        Invoke-XdrgArm -Path '/missing' -ApiVersion '2023-09-01' | Should -BeNullOrEmpty
    }

    It 'does not swallow ARM <Status> failures' -ForEach @(@{ Status = 403 }, @{ Status = 429 }, @{ Status = 500 }) {
        Mock Invoke-AzRestMethod { @{ StatusCode = $Status; Content = '{"error":"denied"}' } }
        { Invoke-XdrgArm -Path '/denied' -ApiVersion '2023-09-01' } | Should -Throw "*$Status*"
    }

    It 'propagates transport errors' {
        Mock Invoke-AzRestMethod { throw 'ARM transport unavailable' }
        { Invoke-XdrgArm -Path '/workspace' -ApiVersion '2023-09-01' } | Should -Throw '*ARM transport unavailable*'
    }

    It 'aggregates ARM collection pages into one value envelope without leaking page responses' {
        Mock Invoke-AzRestMethod {
            $body = if ($Path -like '*skiptoken*') {
                @{ value = @(@{ id = '/subscriptions/sub/providers/Microsoft.Example/resources/two'; name = 'two' }) }
            }
            else {
                @{
                    value = @(@{ id = '/subscriptions/sub/providers/Microsoft.Example/resources/one'; name = 'one' })
                    nextLink = 'https://management.azure.com/subscriptions/sub/providers/Microsoft.Example/resources?api-version=2023-09-01&$skiptoken=next'
                }
            }
            @{ StatusCode = 200; Content = ($body | ConvertTo-Json -Depth 5) }
        }
        $output = @(Invoke-XdrgArm -Path '/subscriptions/sub/providers/Microsoft.Example/resources' -ApiVersion '2023-09-01')
        $output.Count | Should -Be 1
        $output[0].value.Count | Should -Be 2
        $output[0].value.name | Should -Be @('one', 'two')
        $output[0].PSObject.Properties.Name | Should -Not -Contain 'StatusCode'
        Should -Invoke Invoke-AzRestMethod -Times 2 -Exactly
        Should -Invoke Invoke-AzRestMethod -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'GET' -and
            $Path -eq '/subscriptions/sub/providers/Microsoft.Example/resources?api-version=2023-09-01&$skiptoken=next'
        }
    }

    It 'preserves one empty ARM collection envelope for callers using value' {
        Mock Invoke-AzRestMethod { @{ StatusCode = 200; Content = '{"value":[]}' } }
        $output = @(Invoke-XdrgArm -Path '/subscriptions/sub/resources' -ApiVersion '2023-09-01')
        $output.Count | Should -Be 1
        $output[0].PSObject.Properties.Name | Should -Contain 'value'
        @($output[0].value).Count | Should -Be 0
    }

    It 'rejects untrusted ARM continuation <Link> before making the second request' -ForEach @(
        @{ Link = 'https://attacker.example/resources' }
        @{ Link = 'http://management.azure.com/subscriptions/sub/resources' }
        @{ Link = 'https://management.azure.com.attacker.example/resources' }
        @{ Link = 'https://management.azure.com@attacker.example/resources' }
        @{ Link = 'https://user@management.azure.com/resources' }
        @{ Link = 'https://management.azure.com:8443/resources' }
        @{ Link = '/subscriptions/sub/resources?$skiptoken=next' }
    ) {
        Mock Invoke-AzRestMethod {
            @{ StatusCode = 200; Content = (@{ value = @(@{ name = 'partial' }); nextLink = $Link } | ConvertTo-Json -Depth 4) }
        }
        $emitted = [System.Collections.Generic.List[object]]::new()
        { Invoke-XdrgArm -Path '/subscriptions/sub/resources' -ApiVersion '2023-09-01' | ForEach-Object { $emitted.Add($_) } } | Should -Throw
        $emitted.Count | Should -Be 0
        Should -Invoke Invoke-AzRestMethod -Times 1 -Exactly
    }

    It 'rejects non-resource initial ARM path <ResourcePath> without making a request' -ForEach @(
        @{ ResourcePath = 'https://management.azure.com/subscriptions/sub/resources' }
        @{ ResourcePath = '//attacker.example/resources' }
        @{ ResourcePath = 'subscriptions/sub/resources' }
    ) {
        Mock Invoke-AzRestMethod { throw 'This request must never run.' }
        { Invoke-XdrgArm -Path $ResourcePath -ApiVersion '2023-09-01' } | Should -Throw
        Should -Invoke Invoke-AzRestMethod -Times 0
    }

    It 'throws for a second-page 404 returned as <FailureMode> rather than dropping the collection' -ForEach @(
        @{ FailureMode = 'response status' }
        @{ FailureMode = 'cmdlet exception' }
    ) {
        Mock Invoke-AzRestMethod {
            if ($Path -like '*skiptoken*') {
                if ($FailureMode -eq 'cmdlet exception') {
                    $exception = [System.Exception]::new('Continuation resource not found')
                    $exception | Add-Member -NotePropertyName StatusCode -NotePropertyValue 404
                    throw $exception
                }
                return @{ StatusCode = 404; Content = '{"error":{"code":"ResourceNotFound"}}' }
            }
            @{
                StatusCode = 200
                Content = '{"value":[{"name":"partial"}],"nextLink":"https://management.azure.com/subscriptions/sub/resources?api-version=2023-09-01&$skiptoken=next"}'
            }
        }
        $emitted = [System.Collections.Generic.List[object]]::new()
        { Invoke-XdrgArm -Path '/subscriptions/sub/resources' -ApiVersion '2023-09-01' | ForEach-Object { $emitted.Add($_) } } | Should -Throw
        $emitted.Count | Should -Be 0
        Should -Invoke Invoke-AzRestMethod -Times 2 -Exactly
    }

    It 'throws at the 100-page ARM ceiling instead of evaluating partial results' {
        Mock Invoke-AzRestMethod {
            @{
                StatusCode = 200
                Content = '{"value":[{"name":"partial"}],"nextLink":"https://management.azure.com/subscriptions/sub/resources?api-version=2023-09-01&$skiptoken=more"}'
            }
        }
        $emitted = [System.Collections.Generic.List[object]]::new()
        { Invoke-XdrgArm -Path '/subscriptions/sub/resources' -ApiVersion '2023-09-01' | ForEach-Object { $emitted.Add($_) } } | Should -Throw '*100 pages*'
        $emitted.Count | Should -Be 0
        Should -Invoke Invoke-AzRestMethod -Times 100 -Exactly
    }
}

Describe 'Connection checks and evidence control flow' {
    BeforeEach {
        $script:connectionDetails = [System.Collections.Generic.List[object]]::new()
        Mock Add-MtTestResultDetail {
            $script:connectionDetails.Add(@{ SkippedBecause = $SkippedBecause; Reason = $SkippedCustomReason })
        }
        Mock Get-MgContext { @{ TenantId = 'offline-tenant' } }
        Mock Get-AzContext { @{ Subscription = @{ Id = 'sub-1' } } }
        Mock Get-ConnectionInformation { [pscustomobject]@{ State = 'Connected' } }
    }

    It '<Service> emits exactly one true and no context objects when connected' -ForEach @(
        @{ Service = 'Graph' }
        @{ Service = 'Azure' }
        @{ Service = 'ExchangeOnline' }
    ) {
        $output = @(Test-XdrgConnection -Service $Service)
        $output.Count | Should -Be 1
        $output[0] | Should -BeOfType ([bool])
        $output[0] | Should -BeTrue
        $script:connectionDetails.Count | Should -Be 0
    }

    It '<Service> records Custom skip and emits exactly one false for an absent context' -ForEach @(
        @{ Service = 'Graph' }
        @{ Service = 'Azure' }
        @{ Service = 'ExchangeOnline' }
    ) {
        Mock Get-MgContext { $null }
        Mock Get-AzContext { $null }
        Mock Get-ConnectionInformation { [pscustomobject]@{ State = 'Disconnected' } }
        $output = @(Test-XdrgConnection -Service $Service)
        $output.Count | Should -Be 1
        $output[0] | Should -BeOfType ([bool])
        $output[0] | Should -BeFalse
        $script:connectionDetails.Count | Should -Be 1
        $script:connectionDetails[0].SkippedBecause | Should -Be 'Custom'
        $script:connectionDetails[0].Reason | Should -Match $Service
    }

    It 'preserves Maester/Pester control-flow exception <Id> for the engine' -ForEach @(
        @{ Id = 'MaesterTestSkipped' }
        @{ Id = 'PesterTestSkipped' }
        @{ Id = 'PesterTestInconclusive' }
        @{ Id = 'PesterTestPending' }
    ) {
        $record = [System.Management.Automation.ErrorRecord]::new(
            [System.Exception]::new('Engine control flow'), $Id,
            [System.Management.Automation.ErrorCategory]::OperationStopped, $null)
        { Assert-XdrgEvidenceError -ErrorRecord $record } | Should -Throw '*Engine control flow*'
    }

    It 'does not emit or rethrow an ordinary evidence error' {
        $record = [System.Management.Automation.ErrorRecord]::new(
            [System.Exception]::new('Graph forbidden'), 'Forbidden',
            [System.Management.Automation.ErrorCategory]::PermissionDenied, $null)
        @(Assert-XdrgEvidenceError -ErrorRecord $record).Count | Should -Be 0
    }
}

Describe 'Detection, host and evidence helpers' {
    It 'normalizes host names: <Name>' -ForEach @(
        @{ Name = ' DC01.Contoso.COM '; Expected = 'dc01' }
        @{ Name = 'SERVER'; Expected = 'server' }
        @{ Name = ''; Expected = '' }
        @{ Name = '   '; Expected = '' }
    ) {
        Get-XdrgShortName -Name $Name | Should -BeExactly $Expected
    }

    It 'parses ISO durations including near-real-time and rejects invalid input' {
        (ConvertFrom-XdrgDuration -Value PT1H).TotalHours | Should -Be 1
        (ConvertFrom-XdrgDuration -Value P1D).TotalDays | Should -Be 1
        (ConvertFrom-XdrgDuration -Value PT0S).TotalSeconds | Should -Be 0
        ConvertFrom-XdrgDuration -Value 'not-a-duration' | Should -BeNullOrEmpty
        ConvertFrom-XdrgDuration -Value '' | Should -BeNullOrEmpty
    }

    It 'deduplicates techniques and subtechniques and retains tactics without techniques' {
        $rule = @{ detectionAction = @{ alertTemplate = @{ tactics = @(
            @{ tactic = 'Execution'; techniques = @(@{ technique = 'T1059'; subTechniques = @('T1059.001', 'T1059.001') }) }
            @{ tactic = 'Discovery'; techniques = @() }
        ) } } }
        $result = @(Get-XdrgRuleTechnique -Rule $rule)
        $result | Should -Be @('T1059', 'T1059.001', 'tactic:Discovery')
    }

    It 'returns zero techniques and actions when mappings are empty' {
        $rule = @{ detectionAction = @{ alertTemplate = @{ tactics = @() }; automatedActions = @{}; responseActions = @() } }
        @(Get-XdrgRuleTechnique -Rule $rule).Count | Should -Be 0
        @(Get-XdrgRuleAutomatedAction -Rule $rule).Count | Should -Be 0
    }

    It 'finds populated automated actions and ignores metadata, empty actions and removed legacy fields' {
        $rule = @{ detectionAction = @{
            automatedActions = @{ '@odata.type' = '#metadata'; isolateDevices = @(@{ identifier = 'deviceId' }); disableUsers = @(); collectInvestigationPackage = $null }
            responseActions = @(@{ '@odata.type' = '#microsoft.graph.security.isolateDevices' }, @{ '@odata.type' = '#microsoft.graph.security.disableUsers' })
        } }
        $names = @(Get-XdrgRuleAutomatedAction -Rule $rule)
        $names.Count | Should -Be 1
        $names[0] | Should -Be 'isolateDevices'
    }

    It 'matches alerts by detector ID or escaped placeholder title, not a substring' {
        $rule = @{ id = 'rule-1'; displayName = 'Fallback'; detectionAction = @{ alertTemplate = @{ title = 'Suspicious [script] on {{DeviceName}}' } } }
        Test-XdrgAlertFromRule -Alert @{ detectorId = 'rule-1'; title = 'different' } -Rule $rule | Should -BeTrue
        Test-XdrgAlertFromRule -Alert @{ title = 'Suspicious [script] on pc01' } -Rule $rule | Should -BeTrue
        Test-XdrgAlertFromRule -Alert @{ detectorId = 'different-rule'; title = 'Suspicious [script] on pc01' } -Rule $rule | Should -BeFalse
        Test-XdrgAlertFromRule -Alert @{ title = 'prefix Suspicious [script] on pc01' } -Rule $rule | Should -BeFalse
        Test-XdrgAlertFromRule -Alert @{ title = 'Suspicious s on pc01' } -Rule $rule | Should -BeFalse
    }

    It 'extracts a useful name from <Type> evidence' -ForEach @(
        @{ Type = 'file'; Data = @{ fileDetails = @{ fileName = 'bad.exe' } }; Name = 'bad.exe' }
        @{ Type = 'process'; Data = @{ imageFile = @{ fileName = 'pwsh.exe' } }; Name = 'pwsh.exe' }
        @{ Type = 'device'; Data = @{ deviceDnsName = 'pc01.contoso.com' }; Name = 'pc01.contoso.com' }
        @{ Type = 'user'; Data = @{ userAccount = @{ userPrincipalName = 'user@contoso.com' } }; Name = 'user@contoso.com' }
        @{ Type = 'mailbox'; Data = @{ primaryAddress = 'mail@contoso.com' }; Name = 'mail@contoso.com' }
        @{ Type = 'analyzedMessage'; Data = @{ subject = 'Example subject' }; Name = 'Example subject' }
        @{ Type = 'url'; Data = @{ url = 'https://example.com' }; Name = 'https://example.com' }
        @{ Type = 'ip'; Data = @{ ipAddress = '192.0.2.1' }; Name = '192.0.2.1' }
        @{ Type = 'registryKey'; Data = @{ registryKey = 'HKLM\Software' }; Name = 'HKLM\Software' }
        @{ Type = 'registryValue'; Data = @{ registryKey = 'HKLM\Software'; registryValueName = 'Example' }; Name = 'HKLM\Software\Example' }
        @{ Type = 'unknown'; Data = @{ detailedRoles = @('Role A', 'Role B') }; Name = 'Role A, Role B' }
    ) {
        $Data['@odata.type'] = "#microsoft.graph.security.$($Type)Evidence"
        $output = @(Get-XdrgEvidenceName -Evidence $Data)
        $output.Count | Should -Be 1
        $output[0].Type | Should -BeExactly $Type
        $output[0].Name | Should -BeExactly $Name
    }
}
