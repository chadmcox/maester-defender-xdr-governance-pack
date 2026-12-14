Checks that the **Standard** or **Strict** preset security policy is turned on for both protection layers: Exchange Online Protection (anti-spam, anti-malware, anti-phishing) and Defender for Office 365 (Safe Links, Safe Attachments, impersonation protection). Preset policies keep settings at Microsoft's recommended values as those values change.

This test overlaps the CISA SCuBA Defender baseline (MS.DEFENDER.1.1). If you run the built-in CISA tests, both results are shown under the same requirement.

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/presetSecurityPolicies), open **Email & collaboration** > **Policies & rules** > **Threat policies** > **Preset security policies**.
2. Turn on **Standard protection** for all recipients, and **Strict protection** for priority accounts.
3. Apply both the Exchange Online Protection and Defender for Office 365 sections.

#### Related links

- [Preset security policies in EOP and Microsoft Defender for Office 365](https://learn.microsoft.com/defender-office-365/preset-security-policies)

<!--- Results --->
%TestResult%
