# Control crosswalk

Generated from `frameworks/xdrg.json`. Each pack test names one `xdrg` requirement in its `Control` attribute; the requirement's `Related` list carries the external framework mappings into every result.

| Requirement | Pillar | Summary | Pack tests | Built-in (SeeAlso) | NIST SP 800-53 r5 | NIST CSF 2.0 | CIS Controls v8.1 | CISA SCuBA | NSA/CISA Top 10 | MCSB | MS SecOps task |
|---|---|---|---|---|---|---|---|---|---|---|---|
| GOV-01 | Governance | Security Administrator role assignments are limited | XDRG.GOV.001 |  | AC-6, AC-2 | PR.AA-05 | 5.4, 6.8 |  | 2 | PA-1 |  |
| GOV-02 | Governance | Secure Score recommendations are implemented or formally risk-accepted | XDRG.SS.001 |  | CM-6, CA-7 | GV.OV-03, ID.IM-01 |  |  | 1 | PV-2 | weekly-secure-score |
| GOV-03 | Governance | Secure Score meets the target and has not regressed | XDRG.SS.002 |  | CA-7, PM-6 | GV.OV-03, ID.IM-01 |  |  |  | GS-10 | weekly-secure-score |
| GOV-04 | Governance | Defender unified RBAC custom roles are in use, assigned to groups and reviewed | XDRG.GOV.002 |  | AC-6 | PR.AA-05 | 6.8 |  |  | PA-7 |  |
| GOV-05 | Governance | Unified audit logging is enabled | Gap |  | AU-2, AU-12 | PR.PS-04 | 8.2 |  |  | LT-3 |  |
| EDR-01 | Endpoint | Onboarded devices report a healthy sensor | XDRG.EDR.001 |  | SI-4 | DE.CM-09 | 13.2 |  | 3 | ES-1 | daily-sensor-health |
| EDR-02 | Endpoint | Discovered devices that can be onboarded are onboarded | XDRG.EDR.002 |  | CM-8 | ID.AM-01 | 1.1, 1.2 |  |  | AM-1 | weekly-device-discovery |
| EDR-03 | Endpoint | Security configuration recommendations are met across the fleet | XDRG.EDR.003 |  | CM-6, CM-2 | PR.PS-01 | 4.1 |  | 1 | PV-1, PV-2 |  |
| EDR-04 | Endpoint | Attack surface reduction rules run in block mode | XDRG.EDR.004 |  | CM-7, SI-3 | PR.PS-05 | 10.5 |  | 10 | ES-2 |  |
| EDR-05 | Endpoint | Tamper protection is on for all devices | XDRG.EDR.005 |  | SI-7, SI-3 | PR.PS-01 | 10.1 |  |  | ES-2 |  |
| EDR-06 | Endpoint | EDR in block mode and network protection are enabled | XDRG.EDR.006 |  | SI-4, SC-7 | DE.CM-09 | 10.7 |  |  | ES-1 |  |
| VM-01 | Vulnerability | Exploitable critical vulnerabilities are remediated within the SLA | XDRG.TVM.001 |  | RA-5, SI-2 | ID.RA-01, PR.PS-02 | 7.7 |  | 5 | PV-6 |  |
| MDO-01 | Email | Standard or Strict preset security policies are enabled | XDRG.MDO.001 |  | SI-3, SI-8 | PR.PS-01 | 9.7 |  | 1 |  |  |
| MDO-02 | Email | Phishing delivered to mailboxes stays within tolerance | XDRG.MDO.002 |  | SI-8, SI-4 | DE.CM-01, DE.AE-02 | 9.7 |  |  |  | weekly-email-threats |
| MDO-03 | Email | Safe Attachments covers SharePoint, OneDrive and Teams | Gap |  | SC-44, SI-3 |  | 10.1 |  |  |  |  |
| MDO-04 | Email | Priority and sensitive accounts receive Strict protection | Gap |  | SI-8 | PR.PS-01 |  |  |  |  |  |
| MDI-01 | Identity | Defender for Identity has no open high-severity health issues | XDRG.MDI.001 |  | SI-4 | DE.CM-03 | 8.2 |  | 3 | LT-2 | daily-sensor-health |
| MDI-02 | Identity | Sensors cover every domain controller, AD FS, AD CS and Entra Connect server | XDRG.MDI.002 |  | SI-4, CM-8 | DE.CM-03 |  |  |  | LT-2 |  |
| MDCA-01 | Cloud apps | Defender for Cloud Apps app connectors and discovery are configured | XDRG.MDCA.001 |  | SI-4, CM-8 | ID.AM-02 | 2.1 |  |  | LT-1 |  |
| OPS-01 | Operations | High and medium incidents are triaged within the SLA | XDRG.OPS.001 |  | IR-4, IR-5 | RS.MA-02, RS.MA-03 | 17.4 |  |  | IR-5 | daily-incident-queue |
| OPS-02 | Operations | Open incidents are resolved within the SLA | XDRG.OPS.002 |  | IR-4 | RS.MA-01, RS.MI-01 |  |  |  | IR-6 | daily-incident-queue |
| OPS-03 | Operations | Custom detection rules are active: none auto-disabled or abandoned while disabled | XDRG.OPS.003 |  | SI-4, CA-7 | DE.AE-02 | 13.1 |  |  | LT-1 | monthly-detection-tuning |
| OPS-04 | Operations | Malicious evidence is remediated automatically and promptly, not left pending | XDRG.OPS.007 |  | IR-4 | RS.MI-01 |  |  |  | IR-6 |  |
| OPS-05 | Operations | Incident email notification rules reach a monitored mailbox | Gap |  | IR-6 | DE.AE-06 |  |  |  |  |  |
| OPS-06 | Operations | Custom detection rules are documented, owned, mapped to MITRE ATT&CK and reviewed on schedule | XDRG.OPS.004, XDRG.OPS.006 |  | SI-4, CM-3, CA-7 | DE.AE-02, GV.RR-02, ID.IM-02 | 13.1 |  |  | LT-1 | monthly-detection-tuning |
| OPS-07 | Operations | Custom detection rules are tuned: false-positive rate, alert volume and classification within tolerance | XDRG.OPS.005 |  | SI-4, IR-4, AU-6 | DE.AE-02, ID.IM-02 | 13.11 |  |  | LT-1 | monthly-detection-tuning |
| LOG-01 | Logging | Defender XDR data is streamed to the SIEM with the required retention | XDRG.LOG.001 |  | AU-6, AU-11 | DE.AE-03 | 8.10, 8.11 |  |  | LT-5 |  |

The `nist-800-53-r5` key resolves against Maester's installed control catalogue. Contract tests reject unresolved references.

Six `cisa-scuba:MS.DEFENDER.*` IDs and matching `SeeAlso` entries were absent from both Maester 3.0.0 and the current upstream catalogue. Only those invalid references were removed; all valid crosswalks and all requirement IDs remain unchanged. No replacement was guessed. [Issue #10](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/10) tracks reviewed replacements and the four resulting coverage gaps.

> A mapping says a test **supports** a requirement. It does not mean the tenant complies with the framework.
