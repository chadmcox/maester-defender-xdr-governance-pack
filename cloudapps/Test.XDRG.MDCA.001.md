Checks that **Microsoft Defender for Cloud Apps** can see your SaaS estate:

* **App connectors.** Each required application has sent activity to `CloudAppEvents` recently. A connector that has gone quiet usually means expired credentials or a revoked consent, and it silently removes the data behind cloud app detections, session policies and the SaaS security initiative.
* **Cloud discovery.** At least one cloud discovery stream (the Defender for Endpoint integration or a firewall/proxy log upload) has discovered apps in the period. Without it, shadow IT is invisible.

Evidence:

* Advanced Hunting `CloudAppEvents`, summarised by `Application`.
* Graph `GET /security/dataDiscovery/cloudAppDiscovery/uploadedStreams` and `aggregatedAppsDetails(period=duration'P7D')` (beta, `CloudApp-Discovery.Read.All`).

Set the apps you require in `GlobalSettings` › `Xdrg.RequiredCloudApps`, using the `Application` names shown in the result (for example `Microsoft Exchange Online`, `Salesforce`, `ServiceNow`, `GitHub` or `Okta`).

#### Remediation action

1. Open **Settings > Cloud apps > Connected apps > App connectors** in the [Microsoft Defender portal](https://security.microsoft.com/cloudapps/settings?tabid=appConnectors) and reconnect any app marked with an error or not listed.
2. Turn on **Microsoft Defender for Endpoint integration** under **Settings > Cloud apps > Cloud discovery**, and on the endpoint side turn on **Microsoft Defender for Cloud Apps** in **Settings > Endpoints > Advanced features**. Add log collectors for egress points that Defender for Endpoint doesn't cover.
3. Re-run the test after a day of data.

#### Related links

- [Connect apps to get visibility and control](https://learn.microsoft.com/defender-cloud-apps/enable-instant-visibility-protection-and-governance-actions-for-your-apps)
- [Set up Cloud Discovery](https://learn.microsoft.com/defender-cloud-apps/set-up-cloud-discovery)
- [Work with discovered apps via Graph API](https://learn.microsoft.com/defender-cloud-apps/discovered-apps-api-graph)

<!--- Results --->
%TestResult%
