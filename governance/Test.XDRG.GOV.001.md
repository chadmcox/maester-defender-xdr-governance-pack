Checks that only a small number of principals hold a permanent (active) **Security Administrator** assignment. Security Administrator can change every Defender XDR policy, turn off protections and read sensitive security data, so standing access should be limited, and day-to-day work should use Defender XDR Unified RBAC roles or eligible (just-in-time) assignments through Privileged Identity Management.

Evidence: Microsoft Graph `GET /roleManagement/directory/roleAssignments` (active assignments only; PIM eligible assignments are not counted).

#### Remediation action

1. In the [Microsoft Entra admin center](https://entra.microsoft.com/#view/Microsoft_AAD_IAM/RolesManagementMenuBlade/~/AllRoles), open **Roles & admins** > **Security Administrator**.
2. Convert standing assignments to **eligible** in Privileged Identity Management, and remove accounts that no longer need the role.
3. Grant SOC analysts least-privilege Defender XDR Unified RBAC roles instead of the Entra role.

#### Related links

- [Microsoft Defender XDR Unified role-based access control](https://learn.microsoft.com/defender-xdr/manage-rbac)

<!--- Results --->
%TestResult%
