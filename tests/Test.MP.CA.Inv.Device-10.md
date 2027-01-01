A compliance policy that asks for a device threat level or a machine risk score needs a connector that sends threat data. Without it the threat level is not enforced, or devices stay not compliant.

**Not proven:** that the threat defense app runs on each device, or that the heartbeat is recent enough.

[Which connectors count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Device-10.md).

## How to fix

Enable the Mobile Threat Defense connector for the platforms of the policy, or remove the threat level.

See [Enable the Mobile Threat Defense connector](https://learn.microsoft.com/en-us/intune/device-security/mobile-threat-defense/enable-connector).

<!--- Results --->
%TestResult%
