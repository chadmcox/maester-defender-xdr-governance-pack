# Maester – Defender XDR Governance Pack (XDRG)

A custom test suite for [Maester](https://maester.dev) 3.x that turns Microsoft Defender XDR into **governance evidence**. It combines Microsoft Graph, Advanced Hunting (KQL), Microsoft Secure Score and ARM configuration evidence. Requirements crosswalk to NIST, CIS, NSA/CISA guidance, the Microsoft cloud security benchmark and Microsoft security operations guides. Invalid CISA SCuBA references were removed in 0.3.1; their replacement is tracked explicitly, not guessed.

> Status: **0.3.1 – offline validated** against Maester 3.0.0. The same 24 tests cover 23 of 27 baseline requirements; 4 are explicit gaps, not verified built-in coverage. API shapes and PowerShell execution are unit-tested, not verified against a tenant. Complete the [live-verification checks](docs/validation.md) before relying on the evidence.

## How it works

```
frameworks/xdrg.json  ──►  one requirement per control (EDR-01, MDO-01, OPS-01 …)
        │                   └─ Related: nist-800-53-r5, nist-csf-2, cis-controls-v8, nsa-cisa-top10, ms-mcsb, ms-secops
        ▼
Test.XDRG.*.ps1      ──►  Control = 'xdrg:EDR-01'   (one mapping per test; the crosswalk comes from the framework file)
        ▼
Maester report       ──►  results grouped by requirement, with every related framework control attached
```

* **One baseline, many frameworks.** Tests reference a single `xdrg` requirement. The requirement's `Related` list in [`frameworks/xdrg.json`](frameworks/xdrg.json) carries the NIST, CIS, CISA, NSA and Microsoft mappings, so a mapping change is one edit.
* **Families for breadth.** `XDRG.SS.001` returns one row per Secure Score recommendation, and `XDRG.EDR.003` returns one row per Defender Vulnerability Management secure configuration.
* **No invented coverage.** GOV-05, MDO-03, MDO-04 and OPS-05 remain requirements but have no verified test mapping. See [the crosswalk defect](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/10).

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
| `Xdrg.SecureScoreServices` | all | XDRG.SS.001 (use exact `service` values observed in your control profiles) |
| `Xdrg.DetectionLookbackDays` | 90 | XDRG.OPS.005 |
| `Xdrg.IdentityServers` | none (auto-discovery) | XDRG.MDI.002 – identity servers that must have a sensor |
| `Xdrg.RequiredCloudApps` | Exchange Online, SharePoint Online, OneDrive for Business, Teams | XDRG.MDCA.001 |
| `Xdrg.SentinelWorkspaceResourceId` | empty (test skipped) | XDRG.LOG.001 |

Map Secure Score controls to specific requirements in [`helpers/securescore-map.json`](helpers/securescore-map.json). Use `tools/Export-XdrgSecureScoreControls.ps1` to list your tenant's control ids.

## Coverage and gaps

```powershell
./custom/xdr-governance/tools/Get-XdrgCoverage.ps1 | Format-Table
```

Lists every requirement as **Covered**, **Built-in only** or **Gap**. In 0.3.1 GOV-05, MDO-03, MDO-04 and OPS-05 are gaps: their old `CISA.MS.DEFENDER.*` references do not exist in the current Maester catalogue. No replacement mappings or new governance tests were invented. Coverage is a mapping check, not proof that controls pass.

## Development

Use PowerShell 7. These checks do not need Graph, Azure or Exchange connections.

```powershell
Install-Module Maester -MinimumVersion 3.0.0 -Scope CurrentUser -Force
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser -Force

pwsh -NoProfile -File .\tools\Test-XdrgPack.ps1 -Check All
```

Run individual stages with `-Check Parse`, `Analyzer`, `Discovery`, `Contract` or `Unit`. The runner parses every PowerShell file, rejects analyzer errors/warnings, validates all 24 tests with `Get-MtTest`, and runs Pester 5 contract/unit tests. `test-results` contains per-stage JSON and NUnit XML; it is ignored by git. `.github/workflows/ci.yml` runs the same stages on push and pull request and uploads the results even on failure.

The unit harness mocks Graph, ARM, Az context, Exchange and Maester detail calls. It checks boolean-only output, explicit skips, markdown and the meaningful pass/fail/investigate paths. Informational OPS.006 intentionally has no failing coverage verdict; families are tested through their instance sources and individual instances.

## Issue reporting

`tools/Publish-XdrgIssues.ps1` is shared by both workflows:

| Label | Purpose |
|---|---|
| `xdrg-bug` (`d73a4a`) | CI failures, verification questions and tenant results with an execution Error |
| `xdrg-finding` (`fbca04`) | Failed, Investigate or Error tenant results, with an `area:*` label |

CI publishes only for pushes to `main`, never pull requests. Repeated failures comment on the existing check issue; a passing check closes it. Tenant issues are matched by the base test ID, including family instances; they close only when the observed test/family passes, not when skipped or absent.

**Tenant finding publication is off by default. Keep the repository private if you enable it.** Set repository variable `XDRG_CREATE_FINDING_ISSUES=true`, or select `create_finding_issues` when manually dispatching the live workflow. Either enables publication. The run must contain exactly one Maester `TestResults-*.json` file. Job summaries are generated even when issue publication is off.

The reporter redacts common identifiers/tokens, withholds raw exception responses and bounds issue text. Redaction is defense in depth, not a guarantee that arbitrary markdown is safe to disclose. Maester result artifacts and job summaries can also contain tenant details; restrict their access and retention. Turning the switch off does not remove previously published issues.

Dry-run the synthetic fixtures without writing issues (a signed-in `gh` account with repository read access is needed for deduplication reads):

```powershell
.\tools\Publish-XdrgIssues.ps1 -Mode CI -ResultsPath .\tests\fixtures\issue-ci.json `
    -Repository chadmcox/maester-defender-xdr-governance-pack -DryRun
.\tools\Publish-XdrgIssues.ps1 -Mode Tenant -ResultsPath .\tests\fixtures\issue-tenant.json `
    -Repository chadmcox/maester-defender-xdr-governance-pack -DryRun
```

Only explicit `-Publish` authorizes GitHub writes. Never publish the sample findings to a real repository.

## Adding a test

```powershell
New-MtTest -Id XDRG.EDR.007 -Title 'Device control policies are enforced' -Service Graph -Severity Medium -Path ./custom/xdr-governance/endpoint
```

Then set `Control = ('xdrg:<requirement>')`, dot-source `../helpers/Xdrg.Helpers.ps1` inside the function, and use `Invoke-XdrgHunting` or `Invoke-XdrgGraph`. If the requirement is new, add it to `frameworks/xdrg.json` with its `Related` mappings.

## Notes

* Framework files hold **identifiers and facts only**, not benchmark text. CIS content is licensed by the Center for Internet Security.
* A mapping says a test *supports* a requirement. It does not make the tenant compliant with a framework.
* The `ms-secops` task labels are defined by this pack to reference the cadence in Microsoft's Defender XDR, Endpoint, Office 365 and Identity security operations guides.
