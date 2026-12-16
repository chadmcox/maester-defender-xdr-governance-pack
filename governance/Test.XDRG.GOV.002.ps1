function Test-XdrgUnifiedRbac {
    [MaesterTest(
        Id = 'XDRG.GOV.002',
        Title = 'Defender unified RBAC is in use, assigned to groups and least privilege',
        Product = 'Defender XDR',
        Feature = 'unified-rbac',
        Area = 'privileged-access',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1078.004', 'T1098'),
        Control = ('xdrg:GOV-04'),
        Service = 'Graph',
        License = 'DEFENDER_XDR',
        Permission = 'Graph:Scope:RoleManagement.Read.Defender',
        Tag = 'XDRG'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Most role assignments that may name individual users instead of groups.
        [ValidateRange(0, 1000)] [int] $MaxDirectUserAssignments = 0,

        # Fail when a custom role exists but is not assigned to anyone.
        [bool] $FailOnUnassignedRoles = $false,

        # Most principals (users and groups) a single role assignment may name.
        [ValidateRange(1, 1000)] [int] $MaxPrincipalsPerAssignment = 10
    )
    . "$PSScriptRoot/../helpers/Xdrg.Helpers.ps1"
    if (-not (Test-XdrgConnection Graph)) { return }

    try {
        # Beta: /roleManagement/defender/roleDefinitions and /roleAssignments
        try {
            $defs = @(Invoke-XdrgGraph -RelativeUri 'roleManagement/defender/roleDefinitions' -ApiVersion beta)
            $asgs = @(Invoke-XdrgGraph -RelativeUri 'roleManagement/defender/roleAssignments?$expand=principals' -ApiVersion beta)
        }
        catch {
            Add-MtTestResultDetail -Result 'Defender unified RBAC could not be read. Grant RoleManagement.Read.Defender and confirm unified RBAC is activated in Settings > Microsoft Defender XDR > Permissions and roles.' -Investigate
            return $false
        }

        $custom = @($defs | Where-Object { -not $_.isBuiltIn })
        if ($custom.Count -eq 0) {
            Add-MtTestResultDetail -Result "No custom Defender unified RBAC roles exist ($($defs.Count) role definition(s) returned). Access is probably still granted only through Microsoft Entra roles such as Security Administrator, which are tenant-wide and broader than most analysts need."
            return $false
        }

        # Expanded directory objects expose their type even when other properties are restricted.
        $principalType = @{}
        foreach ($a in $asgs) {
            foreach ($p in @($a.principals)) {
                if ($p.id) { $principalType[[string]$p.id] = ([string]$p.'@odata.type') -replace '^#microsoft.graph.', '' }
            }
        }
        $unknown = @($asgs | ForEach-Object { $_.principalIds } | Where-Object { $_ -and $principalType[[string]$_] -notin 'user', 'group' })
        if ($unknown.Count) {
            Add-MtTestResultDetail -Result 'One or more role principals could not be confirmed as users or groups. Verify expanded principal visibility and assignment principal types; do not assume a failed user lookup means a group.' -Investigate
            return $false
        }

        $defById = @{}
        foreach ($d in $defs) { $defById[[string]$d.id] = $d }
        $issues = [System.Collections.Generic.List[object]]::new()
        $rows = foreach ($a in $asgs) {
            $def = $defById[[string]$a.roleDefinitionId]
            $pids = @($a.principalIds | Where-Object { $_ })
            $users = @($pids | Where-Object { $principalType[[string]$_] -eq 'user' })
            $flags = @()
            if ($pids.Count -eq 0) { $flags += 'No principals' }
            if ($users.Count) { $flags += "Direct users: $($users -join ', ')" }
            if ($pids.Count -gt $MaxPrincipalsPerAssignment) { $flags += "$($pids.Count) principals" }
            [pscustomobject]@{
                Assignment = $a.displayName
                Role       = if ($def) { $def.displayName } else { $a.roleDefinitionId }
                Principals = $pids.Count
                Users      = $users.Count
                Scope      = (@($a.appScopeIds) + @($a.directoryScopeIds) | Where-Object { $_ }) -join ', '
                Flags      = $flags -join '; '
            }
        }
        $rows = @($rows)

        $directUsers = ($rows | Measure-Object -Property Users -Sum).Sum
        if ($directUsers -gt $MaxDirectUserAssignments) { $issues.Add("$directUsers direct user assignment(s); the limit is $MaxDirectUserAssignments. Assign roles to groups (ideally role-assignable groups under PIM).") }
        $empty = @($rows | Where-Object { $_.Principals -eq 0 })
        if ($empty.Count) { $issues.Add("$($empty.Count) assignment(s) name no principals.") }
        $wide = @($rows | Where-Object { $_.Principals -gt $MaxPrincipalsPerAssignment })
        if ($wide.Count) { $issues.Add("$($wide.Count) assignment(s) name more than $MaxPrincipalsPerAssignment principals.") }
        $assignedIds = @($asgs | ForEach-Object { [string]$_.roleDefinitionId })
        $unassigned = @($custom | Where-Object { [string]$_.id -notin $assignedIds })
        if ($unassigned.Count -and $FailOnUnassignedRoles) { $issues.Add("$($unassigned.Count) custom role(s) are not assigned: $((@($unassigned | ForEach-Object { $_.displayName })) -join ', ').") }

        $roleView = foreach ($d in $custom) {
            [pscustomobject]@{
                Role        = $d.displayName
                Permissions = @($d.rolePermissions | ForEach-Object { $_.allowedResourceActions }).Count
                Assignments = @($asgs | Where-Object { [string]$_.roleDefinitionId -eq [string]$d.id }).Count
            }
        }
        $t1 = ConvertTo-XdrgMarkdownTable -InputObject @($roleView) -Property Role, Permissions, Assignments
        $t2 = ConvertTo-XdrgMarkdownTable -InputObject $rows -Property Assignment, Role, Principals, Users, Scope, Flags -Top 50
        $head = if ($issues.Count -eq 0) {
            "Defender unified RBAC is in use: $($custom.Count) custom role(s), $($rows.Count) assignment(s), all to groups."
        }
        else {
            "Defender unified RBAC needs attention:`n`n- " + ($issues -join "`n- ")
        }
        Add-MtTestResultDetail -Result "$head`n`n**Custom roles**`n`n$t1`n`n**Assignments**`n`n$t2"
        return ($issues.Count -eq 0)
    }
    catch {
        Assert-XdrgEvidenceError -ErrorRecord $_
        Add-MtTestResultDetail -Result 'Defender RBAC evidence could not be evaluated. Check role definitions, assignments and expanded principals.' -Investigate
        return $false
    }
}
