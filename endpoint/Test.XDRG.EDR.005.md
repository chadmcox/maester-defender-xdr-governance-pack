Checks that **tamper protection** is on for every assessed device. Tamper protection stops attackers and local administrators from turning off Microsoft Defender Antivirus, real-time protection or the sensor, which is one of the first steps in most ransomware intrusions.

Evidence: Advanced Hunting secure configuration assessment, matched on configurations named *Tamper Protection*.

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/securitysettings/endpoints/integration), open **Settings** > **Endpoints** > **Advanced features** and turn on **Tamper protection** for the tenant, or deploy it per group through Intune endpoint security policy.
2. Confirm that devices listed below are managed and receiving policy.

#### Related links

- [Protect security settings with tamper protection](https://learn.microsoft.com/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection)

<!--- Results --->
%TestResult%
