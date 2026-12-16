Checks that access to Microsoft Defender is granted through **Defender unified role-based access control (RBAC)** custom roles, assigned to **groups**, rather than through broad tenant-wide Microsoft Entra roles or one-off user assignments.

Unified RBAC lets you give each team only the permissions and data sources it needs (for example, read-only hunting for Tier 1, response actions for Tier 2, settings for platform owners) and scope them to device groups. It is the default model for new Defender for Endpoint and Defender for Identity tenants from 2025, and for new Defender for Office 365 Plan 2 organisations from July 2026; older tenants must activate it per workload.

Evidence: Graph `GET /roleManagement/defender/roleDefinitions` and `/roleAssignments` (beta, `RoleManagement.Read.Defender`), with each principal resolved through `GET /users/{id}` (`User.Read.All`) to tell users from groups.

The test fails when no custom roles exist, when assignments name individual users (more than `MaxDirectUserAssignments`), when an assignment names no principals, or when one assignment names more than `MaxPrincipalsPerAssignment` principals. Which workloads are activated for unified RBAC is not exposed through Graph; confirm it in the portal during the quarterly review.

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/mtp_roles), go to **Settings > Microsoft Defender XDR > Permissions and roles** and activate unified RBAC for every workload you license (import existing roles first).
2. Create custom roles per job function with the fewest permissions and data sources, and assign them to role-assignable Entra groups governed by Privileged Identity Management.
3. Replace direct user assignments with group assignments, and reduce Security Administrator holders (see `XDRG.GOV.001`).

#### Related links

- [Microsoft Defender unified role-based access control](https://learn.microsoft.com/defender-xdr/manage-rbac)
- [Map existing RBAC permissions to unified RBAC](https://learn.microsoft.com/defender-xdr/compare-rbac-roles)
- [Permissions in Defender unified RBAC](https://learn.microsoft.com/defender-xdr/custom-permissions-details)

<!--- Results --->
%TestResult%
