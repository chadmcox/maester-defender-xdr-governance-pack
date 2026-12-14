Checks the incident queue the way the daily task in Microsoft's Defender XDR security operations guidance does: every **high** and **medium** incident must be **assigned** or moved out of *Active* within the triage SLA. An incident that is unassigned and still active after the SLA has not been looked at.

Evidence: Microsoft Graph `GET /security/incidents`.

#### Remediation action

1. Open the [incident queue](https://security.microsoft.com/incidents), filter to *Active*, *Unassigned*, *High* and *Medium*, and assign each incident listed below.
2. If breaches are routine, review SOC staffing, automation (automated investigation and response, playbooks) and alert tuning.
3. Set the SLA to your agreed values with `HighSlaHours` and `MediumSlaHours`.

#### Related links

- [Prioritize incidents in the Microsoft Defender portal](https://learn.microsoft.com/defender-xdr/incident-queue)

<!--- Results --->
%TestResult%
