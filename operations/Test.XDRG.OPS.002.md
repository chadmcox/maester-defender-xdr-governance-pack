Checks that incidents do not stay open past the **resolution SLA** for their severity. Long-open incidents hide active compromises, inflate the queue and make metrics such as mean time to resolve meaningless.

Evidence: Microsoft Graph `GET /security/incidents`. Incidents with status *resolved* or *redirected* are treated as closed.

#### Remediation action

1. Open the [incident queue](https://security.microsoft.com/incidents) and work the incidents listed below to closure, with a classification and determination.
2. Merge or redirect duplicates, and tune the detections that create recurring benign incidents.
3. Set the SLA to your agreed values in `maester-config.json`.

#### Related links

- [Manage incidents in Microsoft Defender](https://learn.microsoft.com/defender-xdr/manage-incidents)

<!--- Results --->
%TestResult%
