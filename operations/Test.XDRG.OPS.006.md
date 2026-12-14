Produces the **inventory** for the monthly custom detection review: every rule with its status, frequency, alert severity, MITRE ATT&CK tactics, automated response actions and creator. It also shows which expected ATT&CK tactics have no enabled custom detection.

This is an *Info* test. It always passes and exists to give the review meeting one current list. Ownership, review age and fidelity are judged per rule by XDRG.OPS.004 and XDRG.OPS.005, and broken rules by XDRG.OPS.003.

Change the expected tactics with the `ExpectedTactics` parameter, for example to match your threat model.

Evidence: Microsoft Graph `GET /security/rules/detectionRules`.

#### Remediation action

1. Bring this report to the monthly detection review (see `docs/custom-detection-review.md`).
2. Add uncovered tactics that matter to your threat model to the detection engineering backlog.

#### Related links

- [Custom detections overview](https://learn.microsoft.com/defender-xdr/custom-detections-overview)

<!--- Results --->
%TestResult%
