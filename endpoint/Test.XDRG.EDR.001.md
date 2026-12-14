Checks that onboarded devices report an **Active** Defender for Endpoint sensor. A sensor that is inactive, misconfigured or has impaired communications means the device is not monitored, even though it shows as onboarded.

Evidence: Advanced Hunting `DeviceInfo` (latest record per device within the lookback window).

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/machines), open **Assets** > **Devices** and filter **Sensor health state** to *Inactive*, *Misconfigured* or *Impaired communications*.
2. Fix the cause for each device: offline devices, proxy or firewall blocking the sensor, the Defender service disabled, or an out-of-date sensor.
3. Offboard devices that have been retired so they stop counting against coverage.

#### Related links

- [Fix unhealthy sensors in Microsoft Defender for Endpoint](https://learn.microsoft.com/defender-endpoint/fix-unhealthy-sensors)

<!--- Results --->
%TestResult%
