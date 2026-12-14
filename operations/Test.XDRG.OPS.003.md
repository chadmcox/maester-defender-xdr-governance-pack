Checks that custom detection rules are actually running. Defender XDR **automatically turns off** a rule (status *autoDisabled*) after repeated failures, for example after a schema change, a query timeout or a removed table. From then on the rule detects nothing, and nobody is told. The test also flags rules left **disabled** for longer than the allowed number of days, because they should be fixed or deleted rather than left in place.

Evidence: Microsoft Graph `GET /security/rules/detectionRules` (`status`, `lastModifiedDateTime`).

Run-level failure details (`lastRunDetails`) were removed from the API on 1 October 2026, so the rule's status is now the signal.

#### Remediation action

1. Open [Custom detection rules](https://security.microsoft.com/custom_detection) and open each rule listed below.
2. For an *auto-disabled* rule, run its query in Advanced Hunting, fix the error (or reduce the result set or frequency), then turn it back on.
3. For a rule left *disabled*, fix and re-enable it, or delete it and record the retirement in your detection catalogue.

#### Related links

- [Manage existing custom detection rules](https://learn.microsoft.com/defender-xdr/custom-detections-manage)

<!--- Results --->
%TestResult%
