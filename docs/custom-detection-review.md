# Custom detection review

Custom detection rules are code that runs in production against your security data. They need the same lifecycle as any other control: an owner, documentation, regular review, tuning and retirement. This pack checks that lifecycle with four tests.

| Test | Question it answers | Result |
|---|---|---|
| **XDRG.OPS.003** | Are rules actually running? | Fails on rules Defender **auto-disabled** after repeated failures, and rules left **disabled** beyond `MaxDisabledDays`. |
| **XDRG.OPS.004** | Is each rule governed? | One result per rule: description, **named and active owner**, **reviewed within 180 days** (90 for rules with automated actions), MITRE ATT&CK mapping, recommended actions, and appropriate severity for automated actions. |
| **XDRG.OPS.005** | Is each rule any good? | One result per rule: **false or benign positive rate**, **alerts per day**, **closures without classification**, and **silent rules** (no alerts in 90 days → Investigate). |
| **XDRG.OPS.006** | What do we have? | Inventory and MITRE ATT&CK tactic coverage for the review meeting. Info only; always passes. |

Run just these with `Invoke-Maester -Path . -Tag DetectionReview`.

## Description conventions

Defender XDR rules have no owner or review-date field, so put both in the rule **description**:

```
Detects Office applications spawning encoded PowerShell (initial access via malicious macro).
Owner: secops-detections@contoso.com
Reviewed: 2026-12-01
Ticket: DET-142
```

* `Owner:` should be a user principal name or a shared mailbox, so the pack can confirm the account is still active. Change the pattern with `OwnerPattern`.
* `Reviewed:` is the date of the last full review (yyyy-MM-dd). When it's missing, the rule's last modified date counts as its last review. Change the pattern with `ReviewedPattern`.

## Monthly review agenda

1. **Broken rules** (OPS.003): fix or retire every auto-disabled rule first. These are blind spots.
2. **Noisy rules** (OPS.005 failures): tune, lower severity, or switch to a single alert per run.
3. **Silent rules** (OPS.005 Investigate): test with a known event or simulation; retire if obsolete.
4. **Overdue reviews and orphaned rules** (OPS.004 failures): assign an owner, review, update `Reviewed:`.
5. **Coverage** (OPS.006): compare tactic coverage with your threat model; add backlog items.
6. **Automated actions**: confirm every rule that isolates devices, disables users or deletes email is still justified and approved.

Record decisions (tuned, retired, accepted) in your detection catalogue or change tickets. That's the audit evidence for NIST SP 800-53 CM-3 and CA-7 and CIS Control 13.11.

## Framework mapping

| Requirement | Tests | Maps to |
|---|---|---|
| xdrg:OPS-03 – rules are active | OPS.003 | NIST 800-53 SI-4, CA-7 · CSF DE.AE-02 · CIS 13.1 · MCSB LT-1 |
| xdrg:OPS-06 – rules are documented, owned and reviewed | OPS.004, OPS.006 | NIST 800-53 SI-4, CM-3, CA-7 · CSF DE.AE-02, GV.RR-02, ID.IM-02 · CIS 13.1 · MCSB LT-1 |
| xdrg:OPS-07 – rules are tuned | OPS.005 | NIST 800-53 SI-4, IR-4, AU-6 · CSF DE.AE-02, ID.IM-02 · CIS 13.11 · MCSB LT-1 |

All three also map to the monthly detection-tuning task in Microsoft's Defender security operations guidance (`ms-secops:monthly-detection-tuning`).

## API notes

* `GET /security/rules/detectionRules` is in Microsoft Graph **v1.0** (October 2026). `isEnabled`, `lastRunDetails`, `detectorId`, `schedule.period`, `alertTemplate.category` and `alertTemplate.mitreTechniques` were **removed on 1 October 2026**. The pack uses `status`, `schedule.frequency` and `alertTemplate.tactics`.
* Alerts are matched to rules on `detectorId` when it equals the rule id, otherwise on the alert template title with `{{column}}` placeholders treated as wildcards. Two rules with the same alert title will share alerts. Give each rule a distinct title.
