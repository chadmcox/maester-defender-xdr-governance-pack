Checks that devices found by Defender for Endpoint **device discovery** with the status *Can be onboarded* are brought under protection. An unmanaged device on the network is a common entry point and is invisible to EDR.

Evidence: Advanced Hunting `DeviceInfo`, `OnboardingStatus`. This test depends on device discovery being enabled (Standard discovery is recommended).

#### Remediation action

1. In the [Microsoft Defender portal](https://security.microsoft.com/machines), open **Assets** > **Devices** > **Computers & Mobile** and filter **Onboarding status** to *Can be onboarded*.
2. Onboard each device with your standard method (Intune, Configuration Manager, Group Policy or script), or tag it as excluded if it is out of scope.

#### Related links

- [Device discovery overview](https://learn.microsoft.com/defender-endpoint/device-discovery)

<!--- Results --->
%TestResult%
