Measures how well each enabled custom detection rule performs, using the classification analysts give its alerts. Reports one result per rule:

| Measure | Fails when |
|---|---|
| **False or benign positive rate**: alerts classified *False positive* or *Informational, expected activity* as a share of classified alerts | Above `MaxNoisePercent` (judged only after `MinClassifiedAlerts` classified alerts) |
| **Alerts per day** | Above `MaxAlertsPerDay`. High volume buries real detections and causes alert fatigue. |
| **Resolved without classification** | Above `MaxUnclassifiedResolvedPercent`. Without classifications, fidelity can't be measured. |
| **Silent rule**: no alerts in the window | Reported as *Investigate* by default. The rule may be broken, mis-scoped or obsolete. |

The lookback window defaults to 90 days. Change it with the `Xdrg.DetectionLookbackDays` global setting.

Evidence: Microsoft Graph `GET /security/alerts_v2` filtered to `detectionSource eq 'customDetection'`, matched to rules on the alert title (`{{column}}` placeholders match any text).

#### Remediation action

1. For a **noisy** rule, look at the false-positive alerts, add exclusions or tighten the query, or lower the alert severity. Record the change and update the `Reviewed:` date (XDRG.OPS.004).
2. For a **high-volume** rule, set the alert template to *single alert per run*, raise thresholds or summarise in the query.
3. For **unclassified** closures, require analysts to set classification and determination when they resolve alerts.
4. For a **silent** rule, test it with a known event or a simulation; if the threat no longer applies, retire it.

#### Related links

- [Classify and resolve alerts](https://learn.microsoft.com/defender-xdr/investigate-alerts)
- [Custom detection best practices](https://learn.microsoft.com/defender-xdr/custom-detections-overview)

<!--- Results --->
%TestResult%
