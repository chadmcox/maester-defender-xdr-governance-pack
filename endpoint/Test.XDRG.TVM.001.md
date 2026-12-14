Checks that **critical** software vulnerabilities **with a known exploit** are remediated within the SLA, measured from the vulnerability's publication date. The default of 14 days is modelled on the two-week timeline in CISA BOD 22-01 (which counts from the date CISA adds a CVE to the Known Exploited Vulnerabilities catalog, not the publication date); set your own SLA with `RemediationSlaDays`.

Evidence: Advanced Hunting `DeviceTvmSoftwareVulnerabilities` joined to `DeviceTvmSoftwareVulnerabilitiesKB`.

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/vulnerabilities/cves), open **Weaknesses**, filter to *Critical* with *Exploit available*, and open each CVE listed below.
2. Request remediation through the linked security recommendation (Intune integration creates the task for the device owner), or patch through your update tooling.
3. Where a patch cannot be applied, record a mitigation or exception with an expiry date.

#### Related links

- [Vulnerabilities in my organization](https://learn.microsoft.com/defender-vulnerability-management/tvm-weaknesses)
- [CISA BOD 22-01](https://www.cisa.gov/news-events/directives/bod-22-01-reducing-significant-risk-known-exploited-vulnerabilities)

<!--- Results --->
%TestResult%
