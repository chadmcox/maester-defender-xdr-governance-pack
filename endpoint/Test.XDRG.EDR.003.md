Evaluates every Defender Vulnerability Management **security recommendation for configuration** (secure configuration assessment) that applies to your devices, and reports one result per configuration. Each configuration passes when the share of applicable devices that fail it is within the allowed percentage.

Evidence: Advanced Hunting `DeviceTvmSecureConfigurationAssessment` joined to `DeviceTvmSecureConfigurationAssessmentKB`.

Configuration categories in scope default to *Security controls*, *Accounts*, *OS* and *Network*. Change them with the `Xdrg.TvmCategories` global setting.

Only the latest assessment per device/configuration is counted. The KB exposes `ConfigurationImpact` (a real number), not `RiskSeverity`; impact is reported as evidence and does not invent a severity override. The family keeps its existing Medium severity and 5% default tolerance.

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/security-recommendations), open **Exposure management** > **Recommendations** (or **Vulnerability management** > **Recommendations**) and find the configuration by name.
2. Deploy the setting through Intune, Group Policy or Configuration Manager, or record a documented exception in the portal.

#### Related links

- [Security recommendations](https://learn.microsoft.com/defender-vulnerability-management/tvm-security-recommendation)

<!--- Results --->
%TestResult%
