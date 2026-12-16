Checks that Defender XDR tables and retention are **configured in your SIEM** to support investigation. This is an ARM configuration check, not evidence that recent events have arrived.

The test reads your Microsoft Sentinel workspace through Azure Resource Manager:

* Microsoft Sentinel is onboarded on the workspace (`onboardingStates/default`).
* The **Microsoft Defender XDR** data connector (`MicrosoftThreatProtection`) is present with at least one enabled data type.
* Each table in `RequiredTables` exists with an Analytics plan and at least `MinAnalyticsRetentionDays` of analytics retention and `MinTotalRetentionDays` of total retention. Inherited retention is resolved against the workspace/table.

Table existence and connector configuration do not prove ingestion freshness or that every requested event stream is enabled. Verify stream selections and recent events separately in your operational monitoring.

Set `GlobalSettings` › `Xdrg.SentinelWorkspaceResourceId` to the workspace resource ID, and connect Azure with `Connect-Maester -Service Azure` (or `Connect-AzAccount`) using an identity with **Reader** (or **Log Analytics Reader**) on the workspace. Without the setting the test is skipped.

Choose retention to match your obligations. Common anchors: CIS Controls v8.1 8.10 (at least 90 days of audit logs), NIST SP 800-53 AU-11 (organisation-defined), and for US federal agencies OMB M-21-31 (12 months active plus 18 months cold storage).

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com), open **Microsoft Sentinel > Configuration > Tables** (or the workspace **Tables** blade in Azure) and raise analytics and total retention for each failing table. XDR tables are created in the workspace when you raise their retention above 30 days.
2. If the Defender XDR connector is missing, connect Sentinel to the Defender portal, or enable the **Microsoft Defender XDR** connector from the Content hub in the Azure portal and select the event tables you need.
3. Record the agreed retention in your logging standard and set `MinAnalyticsRetentionDays` / `MinTotalRetentionDays` to match.

#### Related links

- [Manage tables, tiers and retention in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/manage-table-tiers-retention)
- [Microsoft Defender XDR integration with Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/microsoft-365-defender-sentinel-integration)
- [Manage data retention in a Log Analytics workspace](https://learn.microsoft.com/azure/azure-monitor/logs/data-retention-configure)

<!--- Results --->
%TestResult%
