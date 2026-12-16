Checks that threats Defender has already judged **malicious** are actually removed, quickly, and are not left sitting in an approval queue or a failed action.

Microsoft retired automated investigation and response (AIR) as a separate investigation experience on 1 September 2026; its detection and response capabilities now run inside Defender's default protection stack. The governance question is therefore no longer "is the AIR automation level Full?" but "is malicious evidence being remediated?". This test measures that outcome directly.

Evidence: Graph `GET /security/alerts_v2` for the lookback window. For each alert, the `evidence` items with `verdict` = `malicious` are checked for `remediationStatus` of `remediated`, `prevented` or `blocked`. The test fails when an **open** alert has held unremediated malicious evidence for longer than `MaxPendingHours`, or when the share of fully remediated alerts falls below `MinRemediatedPercent`.

#### Remediation action

1. Open the [Action center](https://security.microsoft.com/action-center) and approve, reject or retry the pending and failed actions for the alerts listed below.
2. In **Settings > Endpoints > Device groups**, make sure device groups that still carry an automation level use **Full – remediate threats automatically**, unless a documented exception applies.
3. For Defender for Office 365, review the **Automated investigation and response** and **Zero-hour auto purge** settings so that malicious messages are purged without approval.
4. Investigate why remediation failed (device offline, file in use, tamper protection exclusions) and record any accepted exception.

#### Related links

- [Review remediation actions following an automated investigation](https://learn.microsoft.com/defender-endpoint/manage-auto-investigation)
- [alert resource type – evidence (Microsoft Graph)](https://learn.microsoft.com/graph/api/resources/security-alert)
- [Microsoft Defender XDR security operations guide](https://learn.microsoft.com/defender-xdr/integrate-microsoft-365-defender-secops-tasks)

<!--- Results --->
%TestResult%
