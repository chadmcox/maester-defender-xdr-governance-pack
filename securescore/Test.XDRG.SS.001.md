Reports one result for every **Microsoft Secure Score** recommendation. A recommendation passes when it has earned its full score. Recommendations marked *Risk accepted* or *Resolved through third party* are reported as skipped with the person, date and reason recorded in Secure Score, so they can be checked against your exceptions register.

Each recommendation maps to the `xdrg:GOV-02` requirement unless `helpers/securescore-map.json` maps it to a more specific requirement (for example a tamper protection recommendation to `xdrg:EDR-05`).

Evidence: Microsoft Graph `GET /security/secureScoreControlProfiles` and the latest `GET /security/secureScores`.

#### Remediation action

1. Open [Microsoft Secure Score](https://security.microsoft.com/securescore?viewid=actions) > **Recommended actions** and find the recommendation by name.
2. Implement it, or set its status to *Risk accepted* or *Resolved through third party* **with a justification**, and record the exception.

#### Related links

- [Microsoft Secure Score](https://learn.microsoft.com/defender-xdr/microsoft-secure-score)

<!--- Results --->
%TestResult%
