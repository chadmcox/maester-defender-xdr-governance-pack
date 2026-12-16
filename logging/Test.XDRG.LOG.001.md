Checks that Defender XDR incidents, alerts and raw hunting data are **kept in your SIEM long enough** to investigate an intrusion that is found late. Advanced Hunting keeps 30 days of raw data; most breaches are discovered later than that.

The test reads your Microsoft Sentinel workspace through Azure Resource Manager:

* Microsoft Sentinel is onboarded on the workspace (`onboardingStates/default`).
* The **Microsoft Defender XDR** data connector (`MicrosoftThreatProtection`) is present. When Sentinel is onboarded to the Defender portal this connector is set up automatically.
* Each table in `RequiredTables` exists in the workspace and keeps at least `MinAnalyticsRetentionDays` of analytics retention and `MinTotalRetentionDays` of total retention (analytics plus long-term / data lake). A table that is missing is not being streamed.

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
