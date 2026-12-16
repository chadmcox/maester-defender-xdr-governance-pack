# Operating rhythm

The pack produces evidence; governance comes from acting on it on a fixed cadence. The `Cadence` fact on each `xdrg` requirement drives this table.

| Cadence | Who | What | Pack evidence |
|---|---|---|---|
| **Daily** | SOC lead | Incident queue triage SLA; sensor and Defender for Identity health | XDRG.OPS.001, XDRG.EDR.001, XDRG.MDI.001, XDRG.OPS.007 |
| **Weekly** | Security engineering | Secure Score change, failing secure configurations, ASR audit-to-block, exploitable critical CVEs, phish delivered, auto-disabled custom detections, onboarding gaps, EDR block mode and network protection, app connector health | XDRG.SS.001/002, XDRG.EDR.002–006, XDRG.MDCA.001, XDRG.TVM.001, XDRG.MDO.002, XDRG.OPS.002/003 |
| **Monthly** | Security manager | Scorecard to leadership (Maester HTML report + trend), exceptions review (skipped Secure Score controls) | All; skipped rows in XDRG.SS.001 |
| **Monthly** | Detection engineering lead | Custom detection review: broken, noisy, silent, orphaned and overdue rules; ATT&CK coverage (see `custom-detection-review.md`) | XDRG.OPS.003–006 (`-Tag DetectionReview`) |
| **Quarterly** | CISO / control owners | Privileged access review, preset policy and Defender for Office review, Defender unified RBAC role review, identity sensor coverage, SIEM retention, re-baseline against new CIS/SCuBA versions, close gaps in the crosswalk | XDRG.GOV.001/002, XDRG.MDI.002, XDRG.LOG.001, XDRG.MDO.001, `tools/Get-XdrgCoverage.ps1` |

## Exceptions

Any control you accept rather than fix is recorded in two places:

1. **Secure Score** – status *Risk accepted* or *Resolved through third party*, with a justification. XDRG.SS.001 shows it as skipped with the person, date and reason.
2. **Your exceptions register** – owner, compensating control, approver and expiry date.

A skipped row without a matching register entry is itself a finding.
