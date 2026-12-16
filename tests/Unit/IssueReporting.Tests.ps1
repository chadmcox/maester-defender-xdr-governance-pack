BeforeAll {
    . (Join-Path $PSScriptRoot '..\..\tools\Publish-XdrgIssues.ps1')
    $script:fixtureRoot = Join-Path $PSScriptRoot '..\fixtures'
    $script:run = 'https://github.com/example/pack/actions/runs/123'
    $script:sha = '1234567890abcdef1234567890abcdef12345678'

    function New-SyntheticIssue {
        [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds only an in-memory synthetic issue; does not change external state.')]
        [CmdletBinding()]
        param([int] $Number, [string] $Title, [string[]] $Labels = @())
        [pscustomobject]@{
            number = $Number
            title = $Title
            labels = @($Labels | ForEach-Object { [pscustomobject]@{ name = $_ } })
        }
    }

    function Invoke-SyntheticReport {
        param([string] $Mode = 'Tenant', [switch] $Write, [switch] $ExplicitDryRun)
        Invoke-XdrgIssueReporting -Mode $Mode -Repository 'example/pack' -ResultsPath $script:inputPath `
            -RunUrl $script:run -CommitSha $script:sha -Publish:$Write -DryRun:$ExplicitDryRun
    }

    function Set-SyntheticTenant {
        [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Writes only the isolated Pester TestDrive fixture required by each test.')]
        [CmdletBinding()]
        param([string[]] $States)
        $tests = @(
            for ($i = 0; $i -lt $States.Count; $i++) {
                @{
                    Id = "XDRG.GOV.001.instance$i"; ParentId = 'XDRG.GOV.001'
                    Title = 'Synthetic role count'; Result = $States[$i]; Severity = 'High'
                    Control = @('xdrg:GOV-01'); ResultDetail = @{ TestResult = 'Synthetic evidence' }
                }
            }
        )
        @{ Tests = $tests } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:inputPath
    }
}

Describe 'XDRG issue lifecycle' {
    BeforeEach {
        $script:inputPath = Join-Path $TestDrive 'results.json'
        Copy-Item (Join-Path $script:fixtureRoot 'issue-tenant.json') $script:inputPath
        $script:openIssues = @()
        $script:requests = [System.Collections.Generic.List[object]]::new()
        $script:previousSummary = $env:GITHUB_STEP_SUMMARY
        $env:GITHUB_STEP_SUMMARY = Join-Path $TestDrive 'summary.md'
        Remove-Item -LiteralPath $env:GITHUB_STEP_SUMMARY -ErrorAction SilentlyContinue
        Mock Invoke-XdrgGitHubRest {
            param($Method, $Endpoint, $Payload, $Paginate)
            $script:requests.Add([pscustomobject]@{ Method = $Method; Endpoint = $Endpoint; Payload = $Payload; Paginate = $Paginate })
            if ($Endpoint -like '*issues?state=*') { return $script:openIssues }
            if ($Endpoint -like '*labels?per_page=*') { return @() }
            return [pscustomobject]@{ number = 99 }
        }
    }

    AfterEach { $env:GITHUB_STEP_SUMMARY = $script:previousSummary }

    It 'creates one finding per base ID, with Error bug labels and framework references' {
        $report = Invoke-SyntheticReport -Write
        $report.Counts.Create | Should -Be 2
        $creates = @($script:requests | Where-Object Endpoint -eq 'repos/example/pack/issues')
        $creates.Count | Should -Be 2
        $gov = $creates | Where-Object { $_.Payload.title -eq '[XDRG.GOV.001] Failed' }
        $gov.Payload.labels | Should -Contain 'xdrg-finding'
        $gov.Payload.labels | Should -Contain 'area:governance'
        $gov.Payload.body | Should -Match 'Test title: Synthetic role count'
        $gov.Payload.body | Should -Match 'instances: 2'
        $gov.Payload.body | Should -Match 'Control: xdrg:GOV-01'
        $gov.Payload.body | Should -Match 'nist-800-53-r5:AC-6'
        $gov.Payload.body | Should -Match 'Severity: High'
        $gov.Payload.body | Should -Match ([regex]::Escape($script:run))
        $errorIssue = $creates | Where-Object { $_.Payload.title -eq '[XDRG.OPS.001] Error' }
        $errorIssue.Payload.labels | Should -Contain 'xdrg-bug'
        $errorIssue.Payload.body | Should -Not -Match 'NEVER PUBLISH|secret-unlabelled-value|RAW RESPONSE'
        $labelWrites = @($script:requests | Where-Object Endpoint -eq 'repos/example/pack/labels')
        ($labelWrites | Where-Object { $_.Payload.name -eq 'xdrg-bug' }).Payload.color | Should -Be 'd73a4a'
        ($labelWrites | Where-Object { $_.Payload.name -eq 'xdrg-finding' }).Payload.color | Should -Be 'fbca04'
    }

    It 'updates a changed result title and comments on repeated failure without replacing user labels' {
        Set-SyntheticTenant @('Error')
        $script:openIssues = @(New-SyntheticIssue 7 '[XDRG.GOV.001] Failed' @('xdrg-finding', 'area:governance', 'owner:human'))
        $report = Invoke-SyntheticReport -Write
        $report.Counts.Create | Should -Be 0
        $report.Counts.Update | Should -Be 1
        $report.Counts.Comment | Should -Be 1
        ($script:requests | Where-Object { $_.Method -eq 'PATCH' }).Payload.title | Should -Be '[XDRG.GOV.001] Error'
        ($script:requests | Where-Object Endpoint -eq 'repos/example/pack/issues/7/labels').Payload.labels | Should -Contain 'xdrg-bug'
        ($script:requests | Where-Object { $_.Method -eq 'PATCH' }).Payload.ContainsKey('labels') | Should -BeFalse
    }

    It 'comments on unchanged repeated failures without unnecessary updates' {
        Set-SyntheticTenant @('Failed')
        $script:openIssues = @(New-SyntheticIssue 7 '[XDRG.GOV.001] Failed' @('xdrg-finding', 'area:governance'))
        $report = Invoke-SyntheticReport -Write
        $report.Counts.Comment | Should -Be 1
        $report.Counts.Update | Should -Be 0
        @($script:requests | Where-Object Endpoint -eq 'repos/example/pack/issues/7/comments').Count | Should -Be 1
    }

    It 'closes only after every instance passes, matching ID rather than old result title' {
        Set-SyntheticTenant @('Passed', 'Passed')
        $script:openIssues = @(New-SyntheticIssue 7 '[XDRG.GOV.001] Investigate')
        $report = Invoke-SyntheticReport -Write
        $report.Counts.Close | Should -Be 1
        ($script:requests | Where-Object { $_.Method -eq 'PATCH' }).Payload.state | Should -Be 'closed'
    }

    It 'does not close when a passing instance precedes a failing instance' {
        Set-SyntheticTenant @('Passed', 'Failed')
        $script:openIssues = @(New-SyntheticIssue 7 '[XDRG.GOV.001] Failed')
        $report = Invoke-SyntheticReport -Write
        $report.Counts.Close | Should -Be 0
        $report.Counts.Comment | Should -Be 1
    }

    It 'holds findings when any instance is <State>' -TestCases @(
        @{ State = 'Skipped' }, @{ State = 'NotRun' }, @{ State = 'Unknown' }
    ) {
        param($State)
        Set-SyntheticTenant @('Passed', $State)
        $script:openIssues = @(New-SyntheticIssue 7 '[XDRG.GOV.001] Failed')
        $report = Invoke-SyntheticReport -Write
        $report.Plans.Count | Should -Be 0
        @($script:requests | Where-Object { $_.Method -in 'POST', 'PATCH' }).Count | Should -Be 0
        $report.Summary | Should -Match 'Held \(skipped/not run\): 1'
    }

    It 'opens Investigate findings and ignores unrelated issue prefixes and pull requests' {
        Set-SyntheticTenant @('Investigate')
        $pr = New-SyntheticIssue 7 '[XDRG.GOV.001] Failed'
        $pr | Add-Member pull_request @{ url = 'synthetic' }
        $script:openIssues = @($pr, (New-SyntheticIssue 8 '[XDRG.GOV.0010] Failed'))
        $report = Invoke-SyntheticReport -Write
        $report.Counts.Create | Should -Be 1
        $report.Plans[0].Title | Should -Be '[XDRG.GOV.001] Investigate'
    }

    It 'defaults to no writes but returns actionable plans and a safe step summary' {
        $report = Invoke-SyntheticReport
        $report.Published | Should -BeFalse
        $report.Counts.Create | Should -Be 2
        @($script:requests | Where-Object { $_.Method -in 'POST', 'PATCH' }).Count | Should -Be 0
        $summary = Get-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Raw
        $summary | Should -Match 'Dry run \(no writes\)'
        $summary | Should -Match 'Checks: 3; Passed: 0; Nonpassing: 3'
        $summary | Should -Match '\[XDRG.GOV.001\] Failed'
        $summary | Should -Not -Match '11111111-2222|secret-unlabelled'
        $script:requests[0].Paginate | Should -BeTrue
    }

    It 'writes CI per-check Result, Total and Failed columns to the step summary' {
        Copy-Item (Join-Path $script:fixtureRoot 'issue-ci.json') $script:inputPath
        $report = Invoke-SyntheticReport -Mode CI
        $summary = Get-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Raw
        $summary | Should -Match '\| Check \| Result \| Total \| Failed \|'
        $summary | Should -Match '\| Pester \| Failed \| 8 \| 1 \|'
        $summary | Should -Match '\| Analyzer \| Passed \| 3 \| 0 \|'
        $report.Nonpassing | Should -Contain '[CI] Pester failing'
        $report.Nonpassing | Should -Not -Contain '[CI] Analyzer failing'
        $summary.Trim() | Should -Be $report.Summary.Trim()
    }

    It 'writes separate tenant instance and base-test count tables with nonpassing titles' {
        $report = Invoke-SyntheticReport
        $summary = Get-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Raw
        $summary | Should -Match 'XDRG instances \(result rows\): 4; Base tests: 3'
        $summary | Should -Match '\| Scope \| Total \| Passed \| Failed \| Investigate \| Skipped \| Error \| NotRun \| Other \|'
        $summary | Should -Match '\| Instances \(result rows\) \| 4 \| 1 \| 1 \| 0 \| 1 \| 1 \| 0 \| 0 \|'
        $summary | Should -Match '\| Base tests \| 3 \| 0 \| 1 \| 0 \| 1 \| 1 \| 0 \| 0 \|'
        $summary | Should -Match '\[XDRG.GOV.001\] Failed: Synthetic role count \(instances: 2\)'
        $summary | Should -Match '\[XDRG.EDR.001\] Skipped / NotRun: Synthetic unavailable service'
        $summary.Trim() | Should -Be $report.Summary.Trim()
    }

    It 'counts every result state without trusting whole-report counts or including non-XDRG rows' {
        Set-SyntheticTenant @('Passed', 'Failed', 'Investigate', 'Skipped', 'Error', 'NotRun', 'Unknown')
        $data = Get-Content $script:inputPath -Raw | ConvertFrom-Json
        $additional = @(
            @{ Id = 'XDRG.SS.001'; Result = 'Passed' }
            @{ Id = 'XDRG.LOG.001'; Result = 'Investigate' }
            @{ Id = 'XDRG.EDR.001'; Result = 'Skipped' }
            @{ Id = 'XDRG.MDI.001'; Result = 'Failed' }
            @{ Id = 'XDRG.TVM.001'; Result = 'NotRun' }
            @{ Id = 'XDRG.MDO.001'; Result = 'Unknown' }
            @{ Id = 'MT.1001'; Result = 'Failed' }
        ) | ForEach-Object {
            [pscustomobject]@{ Id = $_.Id; Result = $_.Result; Title = 'Synthetic summary check'; Severity = 'Medium' }
        }
        $data.Tests = @($data.Tests) + @($additional)
        $data | Add-Member TotalCount 999
        $data | Add-Member PassedCount 999
        $data | ConvertTo-Json -Depth 8 | Set-Content $script:inputPath
        $report = Invoke-SyntheticReport
        $report.Summary | Should -Match '\| Instances \(result rows\) \| 13 \| 2 \| 2 \| 2 \| 2 \| 1 \| 2 \| 2 \|'
        $report.Summary | Should -Match '\| Base tests \| 7 \| 1 \| 1 \| 1 \| 1 \| 1 \| 1 \| 1 \|'
        $report.Nonpassing.Count | Should -Be 6
        $report.Summary | Should -Not -Match 'MT.1001|999'
    }

    It 'escapes table delimiters in redacted CI names' {
        @(@{ Name = 'Pester | synthetic'; Result = 'Failed'; TotalCount = 1; FailedCount = 1 }) |
            ConvertTo-Json | Set-Content $script:inputPath
        (Invoke-SyntheticReport -Mode CI).Summary | Should -Match ([regex]::Escape('| Pester \| synthetic | Failed | 1 | 1 |'))
    }

    It 'uses the pack area label for <Code>' -TestCases @(
        @{ Code = 'EDR'; Area = 'endpoint' }
        @{ Code = 'TVM'; Area = 'endpoint' }
        @{ Code = 'MDI'; Area = 'identity' }
        @{ Code = 'MDCA'; Area = 'cloudapps' }
        @{ Code = 'MDO'; Area = 'email' }
        @{ Code = 'GOV'; Area = 'governance' }
        @{ Code = 'OPS'; Area = 'operations' }
        @{ Code = 'SS'; Area = 'securescore' }
        @{ Code = 'LOG'; Area = 'logging' }
    ) {
        param($Code, $Area)
        @{ Tests = @(@{ Id = "XDRG.$Code.001"; Title = 'Synthetic area finding'; Result = 'Failed' }) } |
            ConvertTo-Json -Depth 5 | Set-Content $script:inputPath
        $report = Invoke-SyntheticReport -Write
        $report.Plans[0].Labels | Should -Contain "area:$Area"
        ($script:requests | Where-Object Endpoint -eq 'repos/example/pack/issues').Payload.labels | Should -Contain "area:$Area"
    }

    It 'accepts installed Maester 3 schema 2.1 shape and preserves Control crosswalks as Related references' {
        # Synthetic fixture follows installed 3.0.0 ConvertTo-MtMaesterResult / ConvertTo-MtNativeRow.
        $report = Invoke-SyntheticReport
        $finding = $report.Plans | Where-Object Title -eq '[XDRG.GOV.001] Failed'
        $finding.Body | Should -Match 'Control: xdrg:GOV-01\r?\n'
        $finding.Body | Should -Match 'Related: [^\r\n]*synthetic-crosswalk:ROLE-1'
        $finding.Body | Should -Match 'Related: [^\r\n]*nist-800-53-r5:AC-2'
        $finding.Body | Should -Match 'Related: [^\r\n]*nist-800-53-r5:AC-6'
        $finding.Body | Should -Not -Match '11111111-2222|Benchmark|TenantId'
    }

    It 'rejects malformed non-array Tests before reading GitHub' {
        '{"Tests":{"Id":"XDRG.GOV.001","Result":"Passed"}}' | Set-Content $script:inputPath
        { Invoke-SyntheticReport -Write } | Should -Throw '*Tests array*'
        $script:requests.Count | Should -Be 0
    }

    It 'supports explicit DryRun with existing findings and never creates labels' {
        $script:openIssues = @(New-SyntheticIssue 7 '[XDRG.GOV.001] Error')
        $report = Invoke-SyntheticReport -ExplicitDryRun
        $report.Counts.Update | Should -Be 1
        $report.Counts.Comment | Should -Be 1
        @($script:requests | Where-Object { $_.Method -in 'POST', 'PATCH' }).Count | Should -Be 0
    }

    It 'rejects conflicting write switches before any GitHub call' {
        { Invoke-SyntheticReport -Write -ExplicitDryRun } | Should -Throw '*either*'
        $script:requests.Count | Should -Be 0
    }

    It 'does not close tests absent from the current report' {
        Set-SyntheticTenant @('Passed')
        $script:openIssues = @(New-SyntheticIssue 7 '[XDRG.EDR.001] Failed')
        (Invoke-SyntheticReport -Write).Counts.Close | Should -Be 0
    }

    It 'reports CI create, repeat comment and close with SHA, test files and counts' {
        Copy-Item (Join-Path $script:fixtureRoot 'issue-ci.json') $script:inputPath
        $script:openIssues = @(New-SyntheticIssue 7 '[CI] Analyzer failing' @('xdrg-bug'))
        $report = Invoke-SyntheticReport -Mode CI -Write
        $report.Counts.Create | Should -Be 1
        $report.Counts.Close | Should -Be 1
        $created = $report.Plans | Where-Object Action -eq Create
        $created.Title | Should -Be '[CI] Pester failing'
        $created.Body | Should -Match 'Synthetic.Tests.ps1'
        $created.Body | Should -Match 'Total: 8; Failed: 1'
        $created.Body | Should -Match $script:sha
        $created.Body | Should -Match ([regex]::Escape($script:run))
        $script:openIssues = @(New-SyntheticIssue 8 '[CI] Pester failing' @('xdrg-bug'))
        (Invoke-SyntheticReport -Mode CI -Write).Counts.Comment | Should -Be 1
        Get-Content $env:GITHUB_STEP_SUMMARY -Raw | Should -Match 'Nonpassing: 1'
    }

    It 'limits CI errors to 60 lines and tenant detail to 200 lines' {
        $long = (1..260 | ForEach-Object { "synthetic detail line $_" }) -join "`n"
        @(@{ Name = 'Pester'; Result = 'Failed'; TotalCount = 1; FailedCount = 1; Errors = @($long); Files = @() }) |
            ConvertTo-Json -Depth 6 | Set-Content $script:inputPath
        $ci = Invoke-SyntheticReport -Mode CI
        $ci.Plans[0].Body | Should -Match 'synthetic detail line 59'
        $ci.Plans[0].Body | Should -Not -Match 'synthetic detail line 60'
        Set-SyntheticTenant @('Failed')
        $data = Get-Content $script:inputPath -Raw | ConvertFrom-Json
        $data.Tests[0].ResultDetail.TestResult = $long
        $data | ConvertTo-Json -Depth 8 | Set-Content $script:inputPath
        $tenant = Invoke-SyntheticReport
        $tenant.Plans[0].Body | Should -Match 'synthetic detail line 198'
        $tenant.Plans[0].Body | Should -Not -Match 'synthetic detail line 199'
        $tenant.Plans[0].Body | Should -Match '\[truncated\]'
    }

    It 'keeps untrusted CI names and one-line truncation on a single line' {
        @(@{ Name = "Pester`nmalformed"; Result = 'Failed'; TotalCount = 1; FailedCount = 1 }) |
            ConvertTo-Json | Set-Content $script:inputPath
        $report = Invoke-SyntheticReport -Mode CI
        $report.Plans[0].Title | Should -Be '[CI] Pester malformed failing'
        (Protect-XdrgIssueText "line1`nline2" -MaxLines 1) | Should -Be 'line1 [truncated]'
    }

    It 'redacts known environment credentials, GUIDs, JWTs, emails, URLs and response blocks from plans' {
        $previousTenant = $env:AZURE_TENANT_ID
        $previousToken = $env:GH_TOKEN
        try {
            $env:AZURE_TENANT_ID = 'synthetic-tenant-sensitive'
            $env:GH_TOKEN = 'synthetic-env-sensitive'
            $text = @'
synthetic-tenant-sensitive
synthetic-env-sensitive
11111111-2222-3333-4444-555555555555
Authorization: Bearer synthetic-inline-sensitive
ghp_abcdefghijklmnopqrstuvwxyz0123456789
eyJhbGciOiJub25lIn0.eyJzdWIiOiJzeW50aGV0aWMifQ.signature
person@example.invalid
https://example.invalid/response?secret=synthetic-query-sensitive
{"unknown": "synthetic-raw-sensitive"}
<response><value>synthetic-xml-sensitive</value></response>
Response body: synthetic-response-sensitive
```
synthetic-fenced-sensitive
```
~~~
synthetic-tilde-sensitive
~~~
@everyone
'@
            Set-SyntheticTenant @('Failed')
            $data = Get-Content $script:inputPath -Raw | ConvertFrom-Json
            $data.Tests[0].ResultDetail.TestResult = $text
            $data | ConvertTo-Json -Depth 8 | Set-Content $script:inputPath
            $result = Invoke-SyntheticReport -Write | ConvertTo-Json -Depth 12
            $writes = $script:requests | ConvertTo-Json -Depth 12
            foreach ($output in $result, $writes) {
                $output | Should -Not -Match 'sensitive|11111111-2222|ghp_abc|eyJhb|person@example|@everyone'
                $output | Should -Match 'REDACTED'
            }
        } finally {
            $env:AZURE_TENANT_ID = $previousTenant
            $env:GH_TOKEN = $previousToken
        }
    }

    It 'fails safely on malformed JSON without echoing input or mutating GitHub' {
        '{ secret-private-input' | Set-Content $script:inputPath
        { Invoke-SyntheticReport -Write } | Should -Throw 'Cannot read result JSON; input content was not logged.'
        $script:requests.Count | Should -Be 0
    }

    It 'rejects multi-tenant reports without closing findings' {
        '{"Tests":[],"Tenants":[{"TenantId":"synthetic"}]}' | Set-Content $script:inputPath
        { Invoke-SyntheticReport -Write } | Should -Throw '*one Maester report*'
        $script:requests.Count | Should -Be 0
    }

    It 'rejects untrusted run URLs and malformed CI states before reading GitHub' {
        { Invoke-XdrgIssueReporting -Mode CI -ResultsPath $script:inputPath -Repository example/pack -RunUrl 'https://example.invalid/?token=private' } |
            Should -Throw '*GitHub Actions*'
        '[{"Name":"Pester","Result":"Unknown"}]' | Set-Content $script:inputPath
        { Invoke-SyntheticReport -Mode CI -Write } | Should -Throw '*CI input*'
        $script:requests.Count | Should -Be 0
    }
}

Describe 'GitHub REST CLI boundary' {
    BeforeEach {
        function gh {
            [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Pester binds these stub parameters in Mock scriptblocks and parameter filters.')]
            [CmdletBinding(PositionalBinding = $false)]
            param(
                [Parameter(ValueFromRemainingArguments)] $Arguments,
                [Parameter(ValueFromPipeline)] $InputObject
            )
            process { }
        }
        $script:previousPrompt = $env:GH_PROMPT_DISABLED
    }
    AfterEach { $env:GH_PROMPT_DISABLED = $script:previousPrompt }

    It 'flattens all slurped REST pages with noninteractive gh and paging switches' {
        Mock gh {
            $global:LASTEXITCODE = 0
            $env:GH_PROMPT_DISABLED | Should -Be '1'
            return '[[{"number":1}],[{"number":2}]]'
        }
        $result = @(Invoke-XdrgGitHubRest -Endpoint 'repos/example/pack/issues?per_page=100' -Paginate)
        $result.Count | Should -Be 2
        $result[1].number | Should -Be 2
        Should -Invoke gh -Times 1 -ParameterFilter { $Arguments -contains '--paginate' -and $Arguments -contains '--slurp' }
    }

    It 'never includes a native CLI exception message in thrown errors' {
        Mock gh { throw 'secret-native-error-private' }
        { Invoke-XdrgGitHubRest -Endpoint repos/example/pack/issues } |
            Should -Throw 'GitHub REST request failed; no response body was logged. Check authentication and issues permission.'
    }

    It 'sends REST payloads through stdin rather than exposing their content in command arguments' {
        Mock gh {
            $global:LASTEXITCODE = 0
            $script:ghArguments = @($Arguments)
            $script:ghInput = $InputObject
            return '{"number":5}'
        }
        $null = Invoke-XdrgGitHubRest -Method POST -Endpoint repos/example/pack/issues -Payload @{ body = 'synthetic evidence' }
        Should -Invoke gh -Times 1
        $script:ghArguments | Should -Contain '--input'
        $script:ghArguments | Should -Contain '-'
        $script:ghArguments | Should -Not -Contain 'synthetic evidence'
        ($script:ghInput | ConvertFrom-Json).body | Should -Be 'synthetic evidence'
    }

    It 'fails safely on an unsuccessful native gh exit code' {
        Mock gh {
            $global:LASTEXITCODE = 1
            return '{"error":"private raw response"}'
        }
        { Invoke-XdrgGitHubRest -Endpoint repos/example/pack/issues } | Should -Throw '*no response body was logged*'
    }
}
