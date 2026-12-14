Checks that every **enabled custom detection rule** in Defender XDR ran successfully on its last run and has run recently. A rule that fails (for example after a schema change, a deleted table or a query timeout) silently stops detecting.

Evidence: Microsoft Graph `GET /security/rules/detectionRules` (beta).

#### Remediation action

1. Open [Custom detection rules](https://security.microsoft.com/custom_detection) and review each rule listed below.
2. Fix the query (check the failure reason), reduce the result set or frequency, or disable and retire rules that are no longer needed.
3. Give every rule an owner and record it in your detection catalogue.

#### Related links

- [Create and manage custom detection rules](https://learn.microsoft.com/defender-xdr/custom-detection-rules)

<!--- Results --->
%TestResult%
