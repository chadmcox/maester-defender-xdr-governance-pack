Checks that attack surface reduction (ASR) rules have moved from **audit** to **block**. A rule in audit mode only logs; it does not stop the behaviour. Rules reporting `Asr*Audited` events on devices are treated as still in audit.

Evidence: Advanced Hunting `DeviceEvents` where `ActionType` starts with `Asr`.

A rule that never fires produces no events, so this test cannot see rules that are not configured at all. Use the ASR rules report or the Intune policy to confirm every rule is deployed.

#### Remediation action

1. Review the audit events for each rule listed below in the [ASR rules report](https://security.microsoft.com/asr) and add exclusions for legitimate line-of-business activity.
2. Switch the rule to **Block** (or **Warn** where users need to override) in your Intune endpoint security policy.
3. Record rules that must stay in audit in `ExcludedAuditActionTypes` in `maester-config.json`, with the business reason in your exceptions register.

#### Related links

- [Attack surface reduction rules deployment overview](https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-deployment)

<!--- Results --->
%TestResult%
