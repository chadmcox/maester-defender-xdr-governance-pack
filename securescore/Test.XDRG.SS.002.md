Tracks **Microsoft Secure Score** as a governance KPI: the current score must meet the target percentage, and it must not have dropped by more than the allowed number of points over the comparison window. A sudden drop usually means a policy was changed or removed, or new products and recommendations were added.

Evidence: Microsoft Graph `GET /security/secureScores` (daily snapshots).

#### Remediation action

1. Open [Microsoft Secure Score](https://security.microsoft.com/securescore?viewid=history) > **History** to see which actions changed during the window.
2. Revert unintended changes, and plan the highest-impact open recommendations into the remediation backlog.
3. Agree the target with leadership and set it in `TargetPercent`.

#### Related links

- [Track your Microsoft Secure Score history and meet goals](https://learn.microsoft.com/defender-xdr/microsoft-secure-score-history-metrics-trends)

<!--- Results --->
%TestResult%
