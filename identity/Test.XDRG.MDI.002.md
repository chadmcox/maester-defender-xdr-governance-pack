Checks that every server that holds the keys to your identity plane has a running **Microsoft Defender for Identity** sensor: domain controllers, AD FS, AD CS and Microsoft Entra Connect servers. An unmonitored domain controller is a blind spot for DCSync, Golden Ticket, Kerberoasting and certificate abuse.

Evidence:

* Graph `GET /security/identities/sensors` (v1.0) for the deployed sensors and their service status.
* Advanced Hunting, to find identity servers that have Defender for Endpoint but no Defender for Identity sensor:
  * `DeviceNetworkEvents`: devices accepting Kerberos (TCP 88) connections are treated as domain controllers.
  * `DeviceProcessEvents`: `Microsoft.IdentityServer.ServiceHost.exe` (AD FS), `certsrv.exe` (AD CS) and `miiserver.exe` (Entra Connect).
  * `ExposureGraphNodes`: devices classified as Domain Controller, ADFS, ADCS or Microsoft Entra ID Connect.
* `Xdrg.IdentityServers` in `GlobalSettings`: servers you list yourself. Use this for identity servers without Defender for Endpoint.

Discovery is a heuristic. A service that has not restarted in the lookback window may not appear in process events, which is why the Exposure Management classification and your own list are also used.

Only a `running` sensor satisfies coverage; `starting` and `onboarding` do not. Missing discovered inventory produces Investigate. The dynamic `criticalityLevel.ruleNames` path and identity-discovery completeness require [live verification](../docs/validation.md); use authoritative `Xdrg.IdentityServers` inventory in the meantime. Hostnames are normalized to their short name: resolve duplicate names across domains before relying on the comparison.

#### Remediation action

1. Install the sensor on each server marked **No sensor**: **Settings > Identities > Sensors > Add sensor** in the [Microsoft Defender portal](https://security.microsoft.com/settings/identities). On servers that already run Defender for Endpoint on Windows Server 2019 or later, activate the unified sensor instead of installing the classic one.
2. For a sensor marked **stopped** or **disabled**, check the server's health issues (see `XDRG.MDI.001`) and restart the sensor service.
3. Add servers that must be excluded (for example being decommissioned) to `ExcludedServers` with a reason in your exceptions register.

#### Related links

- [Defender for Identity prerequisites](https://learn.microsoft.com/defender-for-identity/deploy/prerequisites)
- [sensor resource type (Microsoft Graph)](https://learn.microsoft.com/graph/api/resources/security-sensor)

<!--- Results --->
%TestResult%
