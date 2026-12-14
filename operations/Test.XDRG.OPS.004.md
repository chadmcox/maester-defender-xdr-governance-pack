Reviews each enabled custom detection rule against a governance standard and reports one result per rule:

| Check | Why |
|---|---|
| The rule has a description | Analysts and reviewers need to know what the rule detects and why it exists. |
| The rule has a **named owner**, and the owner's account is active | Rules without an owner, or owned by someone who has left, are never tuned and never retired. |
| The rule was **reviewed** within the interval (shorter for rules that take automated actions) | Detection logic decays as the environment, schema and threats change. |
| The alert maps to **MITRE ATT&CK** | Needed for coverage reporting and for analysts during triage. |
| The alert has **recommended actions** | Gives the analyst a first response step. |
| Rules that isolate devices, disable users or delete email raise **medium or high** alerts | Automated actions must not happen out of sight. |

**Conventions.** Defender XDR has no owner or review-date field, so the pack reads two lines from the rule description:

```
Owner: secops-detections@contoso.com
Reviewed: 2026-12-01
```

Change the patterns with the `OwnerPattern` and `ReviewedPattern` parameters. When there is no `Reviewed:` line, the rule's last modified date counts as its last review.

Evidence: Microsoft Graph `GET /security/rules/detectionRules`, and `GET /users/{owner}` for the owner check.

#### Remediation action

1. Open the rule in [Custom detection rules](https://security.microsoft.com/custom_detection) and select **Edit**.
2. Add the `Owner:` and `Reviewed:` lines to the description, and fill in the MITRE techniques and recommended actions on the alert details page.
3. During the review, re-run the query, check its fidelity (see XDRG.OPS.005), confirm the automated actions are still appropriate, then update the `Reviewed:` date.

#### Related links

- [Create custom detection rules](https://learn.microsoft.com/defender-xdr/custom-detection-rules)
- [Custom detections overview](https://learn.microsoft.com/defender-xdr/custom-detections-overview)

<!--- Results --->
%TestResult%
