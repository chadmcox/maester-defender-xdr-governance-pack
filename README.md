# Maester – Defender XDR Governance Pack (XDRG)

A custom test suite for [Maester](https://maester.dev) 3.x that turns Microsoft Defender XDR into **governance evidence**. It combines Microsoft Graph, Advanced Hunting (KQL) and Microsoft Secure Score. Every result is mapped to **NIST CSF 2.0, NIST SP 800-53 r5, CIS Controls v8.1, CISA SCuBA, the NSA/CISA Top Ten Misconfigurations, the Microsoft cloud security benchmark** and the **Microsoft Defender security operations guides**.

> Status: **0.3.0 – starter**. 24 tests cover 23 of 27 baseline requirements; the other 4 are covered by built-in Maester tests (CISA SCuBA). Nothing is a gap. Validate against a test tenant before relying on the results.

## How it works

```
frameworks/xdrg.json  ──►  one requirement per control (EDR-01, MDO-01, OPS-01 …)
        │                   └─ Related: nist-800-53-r5, nist-csf-2, cis-controls-v8, cisa-scuba, nsa-cisa-top10, ms-mcsb, ms-secops
        ▼
Test.XDRG.*.ps1      ──►  Control = 'xdrg:EDR-01'   (one mapping per test; the crosswalk comes from the framework file)
        ▼
Maester report       ──►  results grouped by requirement, with every related framework control attached
```

* **One baseline, many frameworks.** Tests reference a single `xdrg` requirement. The requirement's `Related` list in [`frameworks/xdrg.json`](frameworks/xdrg.json) carries the NIST, CIS, CISA, NSA and Microsoft mappings, so a mapping change is one edit.
* **Families for breadth.** `XDRG.SS.001` returns one row per Secure Score recommendation, and `XDRG.EDR.003` returns one row per Defender Vulnerability Management secure configuration.
* **Reuse, don't duplicate.** Requirements already covered by built-in Maester tests (CISA SCuBA Defender baseline, ORCA) list them under `SeeAlso`.

## Tests

| ID | Checks | Evidence |
|---|---|---|
| XDRG.EDR.001 | Onboarded devices have a healthy sensor | Advanced Hunting `DeviceInfo` |
| XDRG.EDR.002 | Discoverable devices are onboarded | Advanced Hunting `DeviceInfo` |
| XDRG.EDR.003 | TVM secure configurations met (family) | Advanced Hunting `DeviceTvmSecureConfigurationAssessment` |
| XDRG.EDR.004 | ASR rules in block, not audit | Advanced Hunting `DeviceEvents` |
| XDRG.EDR.005 | Tamper protection on | Advanced Hunting TVM assessment |
| XDRG.EDR.006 | EDR in block mode and network protection on | Advanced Hunting TVM assessment + knowledge base |
| XDRG.TVM.001 | Exploitable critical CVEs within SLA | Advanced Hunting `DeviceTvmSoftwareVulnerabilities` |
| XDRG.MDO.001 | Standard/Strict preset policies enabled | Exchange Online PowerShell |
| XDRG.MDO.002 | Delivered phishing within tolerance | Advanced Hunting `EmailEvents` |
| XDRG.MDI.001 | No open Defender for Identity health issues | Graph `security/identities/healthIssues` (beta) |
| XDRG.MDI.002 | Every DC, AD FS, AD CS and Entra Connect server has a running sensor | Graph `security/identities/sensors`; Advanced Hunting `DeviceNetworkEvents`, `DeviceProcessEvents`, `ExposureGraphNodes` |
| XDRG.MDCA.001 | App connectors sending activity; cloud discovery working | Advanced Hunting `CloudAppEvents`; Graph `cloudAppDiscovery/uploadedStreams` (beta) |
| XDRG.SS.001 | Secure Score recommendations implemented or risk-accepted (family) | Graph `secureScoreControlProfiles` |
| XDRG.SS.002 | Secure Score meets target, no regression | Graph `secureScores` |
| XDRG.OPS.001 | High/medium incidents triaged within SLA | Graph `security/incidents` |
| XDRG.OPS.002 | Open incidents resolved within SLA | Graph `security/incidents` |
| XDRG.OPS.003 | Custom detection rules active: none auto-disabled or abandoned | Graph `security/rules/detectionRules` |
| XDRG.OPS.004 | Custom detection rules documented, owned, MITRE-mapped and reviewed (family) | Graph `security/rules/detectionRules`, `users` |
| XDRG.OPS.005 | Custom detection rules tuned: noise rate, volume, classification, silent rules (family) | Graph `security/alerts_v2` |
| XDRG.OPS.006 | Custom detection inventory and ATT&CK tactic coverage (Info) | Graph `security/rules/detectionRules` |
| XDRG.OPS.007 | Malicious evidence remediated, not left pending | Graph `security/alerts_v2` evidence |
| XDRG.GOV.001 | Security Administrator assignments limited | Graph `roleManagement/directory/roleAssignments` |
| XDRG.GOV.002 | Defender unified RBAC custom roles in use, group-assigned | Graph `roleManagement/defender` (beta) |
| XDRG.LOG.001 | Defender XDR tables in Sentinel with required retention | Azure Resource Manager (workspace, Sentinel, tables) |

The full requirement-by-framework table is in [docs/crosswalk.md](docs/crosswalk.md). The custom detection review process and the `Owner:` / `Reviewed:` description conventions are in [docs/custom-detection-review.md](docs/custom-detection-review.md).

## Quick start

```powershell
Install-Module Maester -Scope CurrentUser
md maester; cd maester
git clone https://github.com/chadmcox/maester-defender-xdr-governance-pack custom/xdr-governance
Copy-Item custom/xdr-governance/maester-config.sample.json ./maester-config.json   # then tune thresholds

Get-MtTest -Path ./custom                       # validates the pack; no connection needed
Connect-Maester -Service Graph, ExchangeOnline, Azure  # Graph scopes in docs/permissions.md; Azure for XDRG.LOG.001
Invoke-Maester -Path .                          # built-in tests + this pack
Invoke-Maester -Path . -Suite XDRG              # this pack only
Invoke-Maester -Path . -Tag DetectionReview     # custom detection review only
```

Keep the pack at `custom/xdr-governance`. Maester discovers tests up to three folders deep, and the pack's tests sit one level below its root.

For scheduled runs, see [`.github/workflows/maester-xdrg.yml`](.github/workflows/maester-xdrg.yml) (GitHub Actions with workload identity federation) and [docs/permissions.md](docs/permissions.md).

## Tuning

All thresholds are test parameters. Set them in `maester-config.json` under `TestSettings`; see [`maester-config.sample.json`](maester-config.sample.json). Pack-wide settings use the `Xdrg.` namespace under `GlobalSettings`:

| Setting | Default | Used by |
|---|---|---|
| `Xdrg.TvmCategories` | Security controls, Accounts, OS, Network | XDRG.EDR.003 |
| `Xdrg.SecureScoreServices` | all | XDRG.SS.001 (for example `["MDATP","MDO"]`) |
| `Xdrg.DetectionLookbackDays` | 90 | XDRG.OPS.005 |
| `Xdrg.IdentityServers` | none (auto-discovery) | XDRG.MDI.002 – identity servers that must have a sensor |
| `Xdrg.RequiredCloudApps` | Exchange Online, SharePoint Online, OneDrive for Business, Teams | XDRG.MDCA.001 |
| `Xdrg.SentinelWorkspaceResourceId` | empty (test skipped) | XDRG.LOG.001 |

Map Secure Score controls to specific requirements in [`helpers/securescore-map.json`](helpers/securescore-map.json). Use `tools/Export-XdrgSecureScoreControls.ps1` to list your tenant's control ids.

## Coverage and gaps

```powershell
./custom/xdr-governance/tools/Get-XdrgCoverage.ps1 | Format-Table
```

Lists every requirement as **Covered**, **Built-in only** or **Gap**. In 0.3.0 there are no gaps: GOV-05, MDO-03, MDO-04 and OPS-05 are covered by the built-in CISA SCuBA Defender tests listed under `SeeAlso`.

## Adding a test

```powershell
New-MtTest -Id XDRG.EDR.007 -Title 'Device control policies are enforced' -Service Graph -Severity Medium -Path ./custom/xdr-governance/endpoint
```

Then set `Control = ('xdrg:<requirement>')`, dot-source `../helpers/Xdrg.Helpers.ps1` inside the function, and use `Invoke-XdrgHunting` or `Invoke-XdrgGraph`. If the requirement is new, add it to `frameworks/xdrg.json` with its `Related` mappings.

## Notes

* Framework files hold **identifiers and facts only**, not benchmark text. CIS content is licensed by the Center for Internet Security.
* A mapping says a test *supports* a requirement. It does not make the tenant compliant with a framework.
* The `ms-secops` task labels are defined by this pack to reference the cadence in Microsoft's Defender XDR, Endpoint, Office 365 and Identity security operations guides.
