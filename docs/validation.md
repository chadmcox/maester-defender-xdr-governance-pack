# Offline validation and live-verification boundary

The 0.3.1 release executes with PowerShell 7, Maester 3.0.0, Pester 5.7.1 and PSScriptAnalyzer. All tenant API calls in the tests are mocked. Discovery and contracts use the actual Maester module. This establishes PowerShell behavior, metadata, output cardinality and documented response-shape handling; it does not compile KQL against a tenant or establish telemetry completeness.

## Maester source, not assumed conventions

Checked the [Maester PowerShell source](https://github.com/maester365/maester/tree/main/powershell) and its engine, including `MaesterTestSchema.psd1`, `Get-MtTest`, `Add-MtTestResultDetail`, `Invoke-MtGraphRequest` and native result conversion.

| Topic | Actual Maester contract / pack behavior |
|---|---|
| Attributes | Singular `Tag` and `Permission`; constant named metadata accepted by `Get-MtTest`. All 24 existing IDs remain. |
| Investigate | `Add-MtTestResultDetail -Investigate` determines the result; returning one boolean is compatible. |
| Skip | Native skip throws the `MaesterTestSkipped` control-flow error. Evidence catches must rethrow it, not convert it to Investigate. Explicit Custom reasons are retained. |
| Families | Instance sources return instances, not booleans. Provider errors remain execution Errors; individual test instances return one boolean or an explicit skip. |
| Graph wrapper | Maester handles paging/cache/batching, defaults to PSObject, and a single GET 404 can return no result. Query parameter keys include `$`, for example `'$expand'`. The pack's wrapper explicitly collects Hashtable pages and rejects incomplete paging. |
| Results | `TestResults-yyyy-MM-dd-HHmmss.json`, schema `2.1`, top-level `Tests`, markdown under `ResultDetail.TestResult`. Reporter fixtures use this shape. |

OPS.006 remains informational: real tactic-coverage gaps return true with inventory detail. Its API-error and disconnection paths are tested; a failing tenant verdict is not invented solely to satisfy a test matrix.

## Confirmed response-shape corrections

**Microsoft documentation:** the [secure-configuration KB](https://learn.microsoft.com/defender-xdr/advanced-hunting-devicetvmsecureconfigurationassessmentkb-table) exposes `ConfigurationImpact` (real), not `RiskSeverity`. EDR.003 now reports impact without inventing a severity override.

The current [detection-rule schema](https://learn.microsoft.com/graph/api/resources/security-detectionrule?view=graph-rest-1.0) uses `status`, duration `schedule.frequency`, query `lookback`, tactics/techniques and grouped `automatedActions`. Removed legacy response-action fallback. [Sensor serviceStatus](https://learn.microsoft.com/graph/api/resources/security-sensor?view=graph-rest-1.0) distinguishes running from starting/onboarding: only running counts as covered.

[Defender role assignments](https://learn.microsoft.com/graph/api/rbacapplicationmultiple-list-roleassignments?view=graph-rest-beta) support expanded `principals`; failed user lookups are not evidence of group assignments. Unknown object types now produce Investigate. The method page documents Defender even though the generic relationship resource's provider list is narrower; the beta route still needs tenant verification.

[Secure Score listing](https://learn.microsoft.com/graph/api/security-list-securescores?view=graph-rest-1.0) documents filtering/top/paging, not `$orderby`; snapshots are collected and sorted locally. Threshold decisions use unrounded values, while markdown is rounded for readability.

[Log Analytics table metadata](https://learn.microsoft.com/rest/api/loganalytics/tables/get?view=rest-loganalytics-2023-09-01) supports retention inheritance. Non-Analytics plans do not bypass analytics-retention checks. ARM workspace/connector/table configuration does **not** prove ingestion freshness; LOG.001 now says so and requires an enabled connector data type.

## KQL inventory

Eleven here-string query templates were extracted from ten test files, including both TVM queries. No `rightouter` joins remain. EDR.006 starts with KB rows and uses `leftouter` so absent assessments cannot disappear. EDR.003/.005/.006 deduplicate the latest device/configuration assessment before counting; verdict denominators use exact counts rather than approximate `dcount`.

| File / query | Schema reviewed | Types and remaining risk |
|---|---|---|
| EDR.001 | [DeviceInfo](https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceinfo-table) | Timestamp datetime; DeviceId, OnboardingStatus, SensorHealthState strings. Status vocabulary is not enumerated; fleet-sized output can reach row limits. |
| EDR.002 | [DeviceInfo](https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceinfo-table) | DeviceType and OSPlatform strings; latest-per-device inventory. Verify exact onboardable statuses and stale inventory. |
| EDR.003 | [Assessment](https://learn.microsoft.com/defender-xdr/advanced-hunting-devicetvmsecureconfigurationassessment-table) + [KB](https://learn.microsoft.com/defender-xdr/advanced-hunting-devicetvmsecureconfigurationassessmentkb-table) | IsApplicable/IsCompliant boolean; ConfigurationImpact real. Category strings are JSON escaped into KQL. |
| EDR.004 | [DeviceEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceevents-table) | ActionType string, Timestamp datetime. ASR event suffix vocabulary is portal-defined; no events is not proof of enforcement. |
| EDR.005 | Assessment + KB above | ConfigurationName string. Exact tamper-protection catalog name/applicability needs confirmation. |
| EDR.006 | Assessment + KB above | Regex values JSON escaped; missing patterns or zero applicability produce Investigate. Exact feature names need confirmation. |
| TVM.001 inventory | [DeviceInfo](https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceinfo-table) | Exact distinct device count for denominator. |
| TVM.001 vulnerabilities | [Vulnerabilities](https://learn.microsoft.com/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilities-table) + [vulnerability KB](https://learn.microsoft.com/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilitieskb-table) | Snapshot table has no Timestamp; PublishedDate datetime, IsExploitAvailable boolean, CvssScore string (display only). Large joins need benchmarking. |
| MDI.002 | [Network](https://learn.microsoft.com/defender-xdr/advanced-hunting-devicenetworkevents-table), [process](https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceprocessevents-table), [exposure graph](https://learn.microsoft.com/defender-xdr/advanced-hunting-exposuregraphnodes-table) | LocalPort int, FileName string, Categories/NodeProperties dynamic; graph has no Timestamp. `ruleNames` child and heuristic completeness are unconfirmed. Strict union no longer hides unavailable tables. |
| MDCA.001 | [CloudAppEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-cloudappevents-table) | Application string; Timestamp datetime. Product names are not guaranteed telemetry literals. |
| MDO.002 | [EmailEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-emailevents-table) | ThreatTypes, DeliveryAction, DeliveryLocation and recipient/domain fields strings; Delivered is a documented action. |

**Recommendation:** benchmark these queries with representative fleet sizes and inspect the [query resource report](https://learn.microsoft.com/defender-xdr/advanced-hunting-limits). The [service quotas](https://learn.microsoft.com/defender-xdr/advanced-hunting-overview#quotas-and-usage-parameters) include row/runtime/resource limits. A 100,000-row hunting response is rejected; smaller responses are not proof that the service never truncated or that inventory is complete. Event lookbacks remain bounded; snapshot tables intentionally have no invented Timestamp filter. No numeric default thresholds were changed.

## Unconfirmed items to verify in a test tenant

| Source | Assumption / documented limitation | Issue |
|---|---|---|
| EDR.001/.002 | Active / Onboarded / Can be onboarded vocabulary; schema defines strings, not enumeration | [#1](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/1) |
| EDR.004 | `Asr*Audited` / `Asr*Blocked` event classification; portal owns detailed vocabulary | [#2](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/2) |
| EDR.005 | Exact tamper-protection KB name and applicable populations | [#3](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/3) |
| EDR.006 | Both default regexes resolve the intended features; candidates `Turn on EDR in block mode` / `Turn on network protection` are suggestions, not verified constants | [#4](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/4) |
| MDI.002 | Dynamic `criticalityLevel.ruleNames` path; canonical UI labels do not establish a nested API contract | [#5](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/5) |
| MDI.002 / fleet queries | Port/process heuristics, short-name collisions, authoritative inventory and representative-scale runtime | [#6](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/6) |
| MDCA.001 | Exact Application strings, including OneDrive vs SharePoint | [#7](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/7) |
| Helpers / OPS.005 | detectorId equality to rule ID and uniqueness of title-only fallback are not guaranteed by alert schema | [#8](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/8) |
| OPS.006 | Tactic is String (docs example `Exploit`), not a closed ATT&CK-name enum | [#9](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/9) |

Six invalid `cisa-scuba:MS.DEFENDER.*` references were also found in the baseline. They are absent from the pack, installed Maester and [current upstream CISA catalogue](https://github.com/maester365/maester/blob/main/tests/cisa/frameworks/cisa-scuba.json). Those invalid mappings/SeeAlso claims were removed without assigning substitutes; all valid mappings and all 27 requirement IDs remain. GOV-05, MDO-03, MDO-04 and OPS-05 are explicit gaps pending [#10](https://github.com/chadmcox/maester-defender-xdr-governance-pack/issues/10).
