[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', 'sourceCases', Justification = 'Pester consumes these cases across discovery and run scopes.')]
param()

BeforeDiscovery {
    $root = (Resolve-Path "$PSScriptRoot\..").Path
    $sourceCases = Get-ChildItem $root -Recurse -Filter 'Test.XDRG.*.ps1' -File | ForEach-Object {
        @{ File = $_.FullName; Name = $_.Name; Id = $_.BaseName -replace '^Test\.', '' }
    }
}

BeforeAll {
    Import-Module Maester -MinimumVersion 3.0.0 -ErrorAction Stop
    Import-Module Pester -RequiredVersion 5.7.1 -ErrorAction Stop
    $script:root = (Resolve-Path "$PSScriptRoot\..").Path
    $script:module = Get-Module Maester
    $script:inventory = @(Get-MtTest -Path $script:root)
    $script:sample = Get-Content "$script:root\maester-config.sample.json" -Raw | ConvertFrom-Json
    $script:permissions = Get-Content "$script:root\docs\permissions.md" -Raw
    $script:frameworkIndex = & $script:module { param($Root) Get-MtFrameworkIndex -Root @($Root) } $script:root
    $script:nist = Get-Content (Join-Path $script:module.ModuleBase 'assets\MaesterNistControls.json') -Raw | ConvertFrom-Json
}

Describe 'Native Maester 3 offline discovery contract' {
    It 'requires Maester 3 or newer and Pester exactly 5.7.1' {
        (Get-Module Maester).Version | Should -BeGreaterOrEqual ([version]'3.0.0')
        (Get-Module Pester).Version | Should -Be ([version]'5.7.1')
    }

    It 'discovers exactly 24 unique test IDs and functions without tenant access' {
        $script:inventory.Count | Should -Be 24
        @($script:inventory.Id | Sort-Object -Unique).Count | Should -Be 24
        @($script:inventory.FunctionName | Sort-Object -Unique).Count | Should -Be 24
        @($script:inventory | Where-Object { -not $_.IsValid } | ForEach-Object {
            "$($_.Id): $($_.Errors | ConvertTo-Json -Compress -Depth 10)"
        }) | Should -BeNullOrEmpty
    }

    It '<Name> contains only function definitions at script scope' -ForEach $sourceCases {
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$null, [ref]$parseErrors)
        $parseErrors | Should -BeNullOrEmpty
        $ast.ParamBlock | Should -BeNullOrEmpty
        $ast.BeginBlock | Should -BeNullOrEmpty
        $ast.ProcessBlock | Should -BeNullOrEmpty
        @($ast.EndBlock.Statements).Count | Should -BeGreaterThan 0
        foreach ($statement in $ast.EndBlock.Statements) {
            $statement | Should -BeOfType ([System.Management.Automation.Language.FunctionDefinitionAst])
        }
    }

    It '<Name> has exactly one native test attribute and matching file ID' -ForEach $sourceCases {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$null, [ref]$null)
        $attributes = @($ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.AttributeAst] -and $node.TypeName.Name -in 'MaesterTest', 'MaesterTestAttribute'
        }, $true))
        $attributes.Count | Should -Be 1
        $test = $script:inventory | Where-Object File -eq $File
        $test.Id | Should -BeExactly $Id
        $test.IsValid | Should -BeTrue -Because ($test.Errors | ConvertTo-Json -Compress -Depth 10)
        $function = $ast.EndBlock.Statements | Where-Object Name -eq $test.FunctionName
        @($function.Body.ParamBlock.Attributes | Where-Object { $_.TypeName.Name -in 'CmdletBinding', 'CmdletBindingAttribute' }).Count | Should -Be 1
        $test.Source | Should -Be 'Custom'
        $test.Suite | Should -Be 'XDRG'
        $test.Tag | Should -Contain 'XDRG'
    }

    It '<Name> documents each parameter immediately above its declaration' -ForEach $sourceCases {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$null, [ref]$null)
        $lines = Get-Content -LiteralPath $File
        foreach ($function in $ast.EndBlock.Statements) {
            foreach ($parameter in $function.Body.ParamBlock.Parameters) {
                $precedingLine = $lines[$parameter.Extent.StartLineNumber - 2]
                $precedingLine | Should -Match '^\s*#\s+\S' -Because "$($function.Name) parameter $($parameter.Name.VariablePath.UserPath)"
            }
        }
        $test = $script:inventory | Where-Object File -eq $File
        foreach ($parameter in $test.Parameters) {
            $parameter.Description | Should -Not -BeNullOrEmpty -Because "$Id parameter $($parameter.Name)"
            if ($parameter.Setting) {
                $parameter.Setting | Should -Match '^Xdrg\.'
                $script:sample.GlobalSettings.PSObject.Properties.Name | Should -Contain $parameter.Setting
            }
        }
    }

    It '<Name> loads shared helpers inside every executable function, not at discovery time' -ForEach $sourceCases {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$null, [ref]$null)
        foreach ($function in $ast.EndBlock.Statements) {
            $dotSources = @($function.Body.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst] -and
                $node.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot -and
                $node.Extent.Text -match 'helpers[/\\]Xdrg\.Helpers\.ps1'
            }, $false))
            $dotSources.Count | Should -Be 1 -Because $function.Name
        }
    }

    It '<Name> ends its companion Markdown with the Maester results placeholder' -ForEach $sourceCases {
        $markdown = [System.IO.Path]::ChangeExtension($File, '.md')
        Test-Path -LiteralPath $markdown | Should -BeTrue
        $text = Get-Content -LiteralPath $markdown -Raw
        $text | Should -Match '(?s)<!--- Results --->\s*\r?\n%TestResult%\s*$'
        ([regex]::Matches($text, '%TestResult%')).Count | Should -Be 1
    }
}

Describe 'Framework and configuration JSON contracts' {
    It 'loads the suite and every framework through the installed Maester schema' {
        $manifest = & $script:module {
            param($Root)
            Get-MtSuiteManifest -File (Join-Path $Root 'endpoint\Test.XDRG.EDR.001.ps1') -Root $Root -Cache @{}
        } $script:root
        $manifest | Should -Not -BeNullOrEmpty
        $script:frameworkIndex.Problems | Should -BeNullOrEmpty
        $suite = Get-Content "$script:root\suite.json" -Raw | ConvertFrom-Json
        $frameworks = @(& $script:module { param($Suite, $Root) Get-MtSuiteFramework -Suite $Suite -Folder $Root } $suite $script:root)
        $frameworks.Count | Should -Be $suite.Frameworks.Count
        foreach ($framework in $frameworks) {
            $framework.IsValid | Should -BeTrue -Because ($framework.Problems -join '; ')
            $framework.Requirements.Count | Should -BeGreaterThan 0
        }
    }

    It 'resolves every direct Control and Related reference against local or installed framework assets' {
        $references = @($script:inventory | ForEach-Object Control)
        foreach ($file in Get-ChildItem "$script:root\frameworks" -Filter '*.json') {
            $framework = Get-Content $file.FullName -Raw | ConvertFrom-Json
            foreach ($requirement in $framework.Requirements) { $references += @($requirement.Related) }
        }
        $unresolved = foreach ($reference in ($references | Where-Object { $_ } | Sort-Object -Unique)) {
            $key, $id = $reference -split ':', 2
            if ($key -eq $script:nist.Framework) {
                if ($id -cnotin $script:nist.Controls.Id) { $reference }
            }
            elseif (-not $script:frameworkIndex.ByKey.ContainsKey($key) -or -not $script:frameworkIndex.ByKey[$key].ById.ContainsKey($id)) {
                $reference
            }
        }
        @($unresolved) | Should -BeNullOrEmpty -Because 'every referenced requirement must exist in the local framework files or the installed Maester framework/NIST assets'
    }

    It 'gives every test a local XDRG benchmark' {
        foreach ($test in $script:inventory) {
            $test.Control | Should -Contain "xdrg:$($test.Benchmark.Requirement)"
            $test.Benchmark.Framework | Should -Be 'xdrg'
        }
    }

    It 'loads sample config through Maester and binds only real parameters and settings' {
        $path = Join-Path $script:root 'maester-config.sample.json'
        $config = & $script:module { param($Path) Resolve-MtRunConfig -Config $Path } $path
        $config | Should -Not -BeNullOrEmpty
        @($script:sample.TestSettings.Id | Sort-Object -Unique).Count | Should -Be $script:sample.TestSettings.Count
        foreach ($entry in $script:sample.TestSettings) {
            $test = $script:inventory | Where-Object Id -eq $entry.Id
            $test | Should -Not -BeNullOrEmpty -Because $entry.Id
            foreach ($name in $entry.Parameters.PSObject.Properties.Name) {
                $test.Parameters.Name | Should -Contain $name -Because $entry.Id
                $parameter = $test.Parameters | Where-Object Name -eq $name
                if ($parameter.AllowedValues) { $entry.Parameters.$name | Should -BeIn $parameter.AllowedValues }
                if ($parameter.Range) {
                    $entry.Parameters.$name | Should -BeGreaterOrEqual $parameter.Range[0]
                    $entry.Parameters.$name | Should -BeLessOrEqual $parameter.Range[1]
                }
            }
        }
        foreach ($name in $script:sample.GlobalSettings.PSObject.Properties.Name) {
            $name | Should -Match '^Xdrg\.'
        }
    }
}

Describe 'Documented permission contract' {
    It 'documents all declared Graph permissions and declares every documented Graph permission' {
        $declared = @($script:inventory.Permission | Where-Object { $_ -like 'Graph:Scope:*' } | ForEach-Object { $_ -replace '^Graph:Scope:', '' } | Sort-Object -Unique)
        $graphTable = ($script:permissions -split '\| Azure \|')[0]
        $documented = @([regex]::Matches($graphTable, '\|\s*`([^`]+\.Read(?:\.[^`]*)?)`\s*\|') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $declared | Should -Be $documented
    }

    It 'maps each documented Graph permission to exactly the tests that declare it' {
        foreach ($permission in ($script:inventory.Permission | Where-Object { $_ -like 'Graph:Scope:*' } | Sort-Object -Unique)) {
            $scope = $permission -replace '^Graph:Scope:', ''
            $pattern = '(?m)^\|[^\r\n]*`' + [regex]::Escape($scope) + '`[^\r\n]*\r?$'
            $row = [regex]::Match($script:permissions, $pattern).Value
            $row | Should -Not -BeNullOrEmpty -Because $scope
            $documentedIds = foreach ($match in [regex]::Matches($row, 'XDRG\.(?<family>[A-Z]+)\.(?<start>\d{3})(?:[\u2013-](?<end>\d{3}))?')) {
                $first = [int]$match.Groups['start'].Value
                $last = if ($match.Groups['end'].Success) { [int]$match.Groups['end'].Value } else { $first }
                foreach ($number in $first..$last) { 'XDRG.{0}.{1:000}' -f $match.Groups['family'].Value, $number }
            }
            $declaredIds = @($script:inventory | Where-Object { $_.Permission -contains $permission } | ForEach-Object Id | Sort-Object -Unique)
            @($documentedIds | Sort-Object -Unique) | Should -Be $declaredIds -Because $scope
        }
    }

    It 'documents app-only Exchange and Azure prerequisites for declared non-Graph services' {
        ($script:inventory | Where-Object Id -eq 'XDRG.LOG.001').Permission | Should -Contain 'Azure:Role:Reader'
        $script:permissions | Should -Match 'Reader'
        $script:permissions | Should -Match 'XDRG.LOG.001'
        ($script:inventory | Where-Object Id -eq 'XDRG.MDO.001').Permission | Should -Contain 'ExchangeOnline:Cmdlet:Get-EOPProtectionPolicyRule'
        ($script:inventory | Where-Object Id -eq 'XDRG.MDO.001').Permission | Should -Contain 'ExchangeOnline:Cmdlet:Get-ATPProtectionPolicyRule'
        $script:permissions | Should -Match 'Exchange.ManageAsApp'
        $script:permissions | Should -Match 'View-Only Configuration'
        $script:permissions | Should -Match 'XDRG.MDO.001'
    }
}
