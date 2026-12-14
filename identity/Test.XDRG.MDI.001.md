Checks that Microsoft Defender for Identity reports **no open health issues** at or above the configured severity. Health issues such as a disconnected sensor, a missing auditing configuration or an expired Directory Service Account mean identity attacks against Active Directory can go undetected.

Evidence: Microsoft Graph `GET /security/identities/healthIssues` (beta).

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/settings/identities?tabid=health), open **Settings** > **Identities** > **Health issues**.
2. Open each issue listed below and follow its recommendation, then close it.

#### Related links

- [Microsoft Defender for Identity health issues](https://learn.microsoft.com/defender-for-identity/health-alerts)

<!--- Results --->
%TestResult%
