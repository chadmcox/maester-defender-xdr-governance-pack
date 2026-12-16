function Test-XdrgSecurityAdministratorCount {
    [MaesterTest(
        Id = 'XDRG.GOV.001',
        Title = 'Security Administrator role assignments are limited',
        Product = 'entra',
        RelatedProduct = ('Defender XDR'),
        Feature = 'role-management',
        Area = 'privileged-access',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1078.004', 'T1098.003'),
        Control = ('xdrg:GOV-01'),
        Service = 'Graph',
        Permission = 'Graph:Scope:RoleManagement.Read.Directory',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Most principals allowed a permanent (active) Security Administrator assignment.
        [ValidateRange(0, 100)] [int] $MaxSecurityAdministrators = 4
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        # Security Administrator built-in role template id
        $roleId = '194ae4cb-b126-40b2-bd5b-6091b380977d'
        $assignments = @(Invoke-MtGraphRequest -RelativeUri 'roleManagement/directory/roleAssignments' `
                -Filter "roleDefinitionId eq '$roleId'" -QueryParameters @{ '$expand' = 'principal' } -ErrorAction Stop)

        $view = foreach ($a in $assignments) {
            [pscustomobject]@{
                Principal = $a.principal.displayName
                Type      = ([string]$a.principal.'@odata.type') -replace '#microsoft.graph.', ''
                UPN       = $a.principal.userPrincipalName
                Scope     = $a.directoryScopeId
            }
        }
        $view = @($view)
        $table = ConvertTo-XdrgMarkdownTable -InputObject $view -Property Principal, Type, UPN, Scope
        $result = "**$($view.Count)** principal(s) hold an active Security Administrator assignment. Allowed: $MaxSecurityAdministrators. Group assignments count once; review their members as well.`n`n$table"
        Add-MtTestResultDetail -Result $result
        return ($view.Count -le $MaxSecurityAdministrators)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Directory role assignments could not be collected. Check RoleManagement.Read.Directory and Graph connectivity.' -Investigate
        return $false
    }
}
