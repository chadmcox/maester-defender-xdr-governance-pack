function Test-XdrgUnifiedRbac {
    [MaesterTest(
        Id                 = 'XDRG.GOV.002',
        Title              = 'Defender unified RBAC is in use, assigned to groups and least privilege',
        Product            = 'Defender XDR',
        Feature            = 'unified-rbac',
        Area               = 'privileged-access',
        ResourceType       = 'Tenant',
        Severity           = 'High',
        UserImpact         = 'Low',
        ImplementationCost = 'Medium',
        Mitre              = ('T1078.004', 'T1098'),
        Control            = ('xdrg:GOV-04'),
        Service            = 'Graph',
        License            = 'DEFENDER_XDR',
        Permission         = ('Graph:Scope:RoleManagement.Read.Defender', 'Graph:Scope:User.Read.All'),
        Tag                = 'XDRG'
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

    # Beta: /roleManagement/defender/roleDefinitions and /roleAssignments
    try {
        $defs = @(Invoke-XdrgGraph -RelativeUri 'roleManagement/defender/roleDefinitions' -ApiVersion beta)
        $asgs = @(Invoke-XdrgGraph -RelativeUri 'roleManagement/defender/roleAssignments' -ApiVersion beta)
    } catch {
        Add-MtTestResultDetail -Result "Defender unified RBAC could not be read: $($_.Exception.Message)`n`nGrant ``RoleManagement.Read.Defender`` and confirm the unified RBAC model is activated in **Settings > Microsoft Defender XDR > Permissions and roles**." -Investigate
        return $null
    }

    $custom = @($defs | Where-Object { -not $_.isBuiltIn })
    if ($custom.Count -eq 0) {
        Add-MtTestResultDetail -Result "No custom Defender unified RBAC roles exist ($($defs.Count) role definition(s) returned). Access is probably still granted only through Microsoft Entra roles such as Security Administrator, which are tenant-wide and broader than most analysts need."
        return $false
    }

    # Classify principals once: a user lookup that succeeds is a direct user assignment.
    $principalType = @{}
    foreach ($id in (@($asgs | ForEach-Object { $_.principalIds }) | Where-Object { $_ } | Sort-Object -Unique | Select-Object -First 300)) {
        try {
            $u = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/$($id)?`$select=id,userPrincipalName,accountEnabled" -OutputType Hashtable -ErrorAction Stop
            $principalType[$id] = "user:$($u.userPrincipalName)$(if ($u.accountEnabled -eq $false) { ' (disabled)' })"
        } catch {
            $principalType[$id] = 'group or other'
        }
    }

    $defById = @{}
    foreach ($d in $defs) { $defById[[string]$d.id] = $d }
    $issues = [System.Collections.Generic.List[object]]::new()
    $rows = foreach ($a in $asgs) {
        $def   = $defById[[string]$a.roleDefinitionId]
        $pids  = @($a.principalIds | Where-Object { $_ })
        $users = @($pids | Where-Object { $principalType[$_] -like 'user:*' } | ForEach-Object { $principalType[$_] -replace '^user:', '' })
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
    $unassigned  = @($custom | Where-Object { [string]$_.id -notin $assignedIds })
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
    } else {
        "Defender unified RBAC needs attention:`n`n- " + ($issues -join "`n- ")
    }
    Add-MtTestResultDetail -Result "$head`n`n**Custom roles**`n`n$t1`n`n**Assignments**`n`n$t2"
    return ($issues.Count -eq 0)
}
