Checks that **EDR in block mode** and **network protection** are turned on wherever they apply.

* EDR in block mode lets Microsoft Defender Antivirus act on post-breach behavioural detections even when another antivirus product is primary and Defender runs in passive mode.
* Network protection blocks connections to malicious and low-reputation domains and IP addresses from any process, and enforces web content filtering and custom network indicators.

Evidence: Advanced Hunting `DeviceTvmSecureConfigurationAssessment`, joined to `DeviceTvmSecureConfigurationAssessmentKB` and filtered by configuration name. The configurations are found by name at run time so the test keeps working when Microsoft adds or renumbers them. Only devices where the configuration is applicable are counted.

#### Remediation action

1. Turn on EDR in block mode in **Settings > Endpoints > Advanced features** in the [Microsoft Defender portal](https://security.microsoft.com/securitysettings/endpoints/integration).
2. Set network protection to **Block** in your Intune endpoint security antivirus or attack surface reduction policy (or Group Policy / Configuration Manager for unmanaged servers). Pilot in audit mode first.
3. Re-check the devices listed below in **Exposure management > Recommendations**.

#### Related links

- [Endpoint detection and response in block mode](https://learn.microsoft.com/defender-endpoint/edr-in-block-mode)
- [Turn on network protection](https://learn.microsoft.com/defender-endpoint/enable-network-protection)

<!--- Results --->
%TestResult%
