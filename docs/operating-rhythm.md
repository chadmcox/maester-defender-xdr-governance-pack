# Operating rhythm

The pack produces evidence; governance comes from acting on it on a fixed cadence. The `Cadence` fact on each `xdrg` requirement drives this table.

| Cadence | Who | What | Pack evidence |
|---|---|---|---|
| **Daily** | SOC lead | Incident queue triage SLA; sensor and Defender for Identity health | XDRG.OPS.001, XDRG.EDR.001, XDRG.MDI.001 |
| **Weekly** | Security engineering | Secure Score change, failing secure configurations, ASR audit-to-block, exploitable critical CVEs, phish delivered, custom detection failures, onboarding gaps | XDRG.SS.001/002, XDRG.EDR.002–005, XDRG.TVM.001, XDRG.MDO.002, XDRG.OPS.002/003 |
| **Monthly** | Security manager | Scorecard to leadership (Maester HTML report + trend), exceptions review (skipped Secure Score controls), detection tuning | All; skipped rows in XDRG.SS.001 |
| **Quarterly** | CISO / control owners | Privileged access review, preset policy and Defender for Office review, re-baseline against new CIS/SCuBA versions, close gaps in the crosswalk | XDRG.GOV.001, XDRG.MDO.001, `tools/Get-XdrgCoverage.ps1` |

## Exceptions

Any control you accept rather than fix is recorded in two places:

1. **Secure Score** – status *Risk accepted* or *Resolved through third party*, with a justification. XDRG.SS.001 shows it as skipped with the person, date and reason.
2. **Your exceptions register** – owner, compensating control, approver and expiry date.

A skipped row without a matching register entry is itself a finding.
