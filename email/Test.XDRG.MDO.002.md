Measures how much mail classified as **phishing** was still **delivered** (to the inbox or junk folder) instead of being blocked or quarantined. A rising count points to policy gaps such as allow lists, transport rules that bypass filtering, or missing impersonation protection.

Evidence: Advanced Hunting `EmailEvents`. The count is at delivery time; zero-hour auto purge (ZAP) may have removed some messages later.

#### Remediation action

1. In [Threat Explorer](https://security.microsoft.com/threatexplorerv3), filter **Threat type** to *Phish* and **Delivery action** to *Delivered*, and look for shared senders, domains or rules.
2. Remove overrides that bypass filtering (tenant allow list entries, transport rules setting SCL -1, advanced delivery entries that are too broad).
3. Make sure preset or custom anti-phishing policies include impersonation and spoof protection, and that ZAP is on.

#### Related links

- [Threat Explorer and Real-time detections](https://learn.microsoft.com/defender-office-365/threat-explorer-real-time-detections-about)

<!--- Results --->
%TestResult%
