# Permissions

Run Maester as an Entra ID app registration (workload identity federation from GitHub Actions or Azure DevOps, or a certificate). Grant **application** permissions and admin consent. Every permission below is read-only.

| Permission (Microsoft Graph, application) | Used by |
|---|---|
| `ThreatHunting.Read.All` | XDRG.EDR.001–006, XDRG.TVM.001, XDRG.MDO.002, XDRG.MDI.002, XDRG.MDCA.001 (Advanced Hunting via `POST /security/runHuntingQuery`) |
| `SecurityEvents.Read.All` | XDRG.SS.001, XDRG.SS.002 (Secure Score) |
| `SecurityIncident.Read.All` | XDRG.OPS.001, XDRG.OPS.002 |
| `CustomDetection.Read.All` | XDRG.OPS.003–006 |
| `SecurityAlert.Read.All` | XDRG.OPS.005 (custom detection alerts), XDRG.OPS.007 (alert evidence) |
| `User.Read.All` | XDRG.OPS.004 (rule owner is an active account) |
| `SecurityIdentitiesHealth.Read.All` | XDRG.MDI.001 (beta API) |
| `SecurityIdentitiesSensors.Read.All` | XDRG.MDI.002 (`/security/identities/sensors`) |
| `CloudApp-Discovery.Read.All` | XDRG.MDCA.001 (cloud discovery streams, beta API) |
| `RoleManagement.Read.Defender` | XDRG.GOV.002 (Defender unified RBAC, beta API) |
| `RoleManagement.Read.Directory` | XDRG.GOV.001 |
| Maester's own baseline permissions | Built-in Maester tests – see the Maester installation guide |

| Azure | Used by |
|---|---|
| **Reader** (or **Log Analytics Reader**) on the Microsoft Sentinel workspace | XDRG.LOG.001 (Azure Resource Manager: workspace, `Microsoft.SecurityInsights` onboarding and data connectors, `tables`) |

Connect with `Connect-Maester -Service Azure` or `Connect-AzAccount`. In GitHub Actions the workflow signs in to Az PowerShell with the same federated identity.

| Exchange Online | Used by |
|---|---|
| `Exchange.ManageAsApp` (Office 365 Exchange Online API) plus the **View-Only Configuration** role group or **Global Reader** | XDRG.MDO.001 and the built-in CISA / ORCA Defender for Office tests |

Exchange Online app-only authentication needs a certificate; it cannot use the Graph access token. Connect it before `Invoke-Maester` with `Connect-ExchangeOnline -AppId <id> -CertificateThumbprint <thumb> -Organization <tenant>.onmicrosoft.com`, or use `Connect-Maester -Service ExchangeOnline` interactively.

## Notes

- **Advanced Hunting quotas.** Event queries are time-bounded; TVM and exposure graph tables are snapshots without an event Timestamp filter. Device inventory outputs and multi-table identity queries still need representative scale testing. The helper rejects a 100,000-row response rather than trusting potentially truncated evidence. See [hunting quotas](https://learn.microsoft.com/defender-xdr/advanced-hunting-overview#quotas-and-usage-parameters).
- **Beta APIs.** Defender for Identity health issues, cloud discovery streams and Defender unified RBAC are beta endpoints and may change. Custom detection rules use v1.0; the properties `isEnabled`, `lastRunDetails`, `detectorId`, `schedule.period`, `alertTemplate.category` and `alertTemplate.mitreTechniques` were removed on 1 October 2026 and are not used.
- **Licensing.** Tests declare `License = 'DEFENDER_XDR'` or `ATP_ENTERPRISE`, so Maester skips them (rather than failing them) in tenants without the product.

GOV.002 uses expanded `principals` directory-object types under `RoleManagement.Read.Defender`; it does not probe `/users` and assume failed lookups mean groups. Unknown principal types produce Investigate. See [Defender role assignments](https://learn.microsoft.com/graph/api/rbacapplicationmultiple-list-roleassignments?view=graph-rest-beta) and [the principal relationship](https://learn.microsoft.com/graph/api/resources/unifiedroleassignmentmultiple?view=graph-rest-beta).

Permission references: [runHuntingQuery](https://learn.microsoft.com/graph/api/security-security-runhuntingquery?view=graph-rest-1.0), [Secure Score](https://learn.microsoft.com/graph/api/security-list-securescores?view=graph-rest-1.0), [detection rules](https://learn.microsoft.com/graph/api/security-rulesroot-list-detectionrules?view=graph-rest-1.0), [sensors](https://learn.microsoft.com/graph/api/security-identitycontainer-list-sensors?view=graph-rest-1.0), [cloud discovery](https://learn.microsoft.com/graph/api/security-cloudappdiscoveryreport-aggregatedappsdetails?view=graph-rest-beta), and [Exchange app-only authentication](https://learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2).

The GitHub workflows separately need `contents: read` and `issues: write`. Only the live workflow needs `id-token: write` for Azure federation. These GitHub permissions do not grant any tenant API access.
