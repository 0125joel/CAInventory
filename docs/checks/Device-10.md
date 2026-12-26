# Device-10: Defender connector

Checks that every assigned compliance policy that requires a device threat level or a machine risk score gets its threat data: a mobile threat defense connector must be Enabled with that platform turned on. Any partner can send the threat level; only Microsoft Defender for Endpoint sends the machine risk score. A Windows compliance policy has only the machine risk score (Microsoft Learn); Graph returns it as `deviceThreatProtectionEnabled`. Not set up and Unavailable connectors block threat messages, and Intune ignores the compliance state of an Unresponsive partner.

**Review question:** Do you want to use the Defender connection as a CA signal?

**How to read the result**
- **Passed:** every assigned compliance policy that requires a device threat level or machine risk score gets threat data from a connector that is Enabled with that policy's platform turned on (`androidEnabled`, `iosEnabled`, `windowsEnabled`, `macEnabled`).
- **Failed:** an assigned compliance policy requires a device threat level, but no Enabled connector has its platform turned on. The same for a machine risk score without the Defender connector: another partner does not count for it. Without partner data Intune either does not enforce the threat level or, when the connector requires partner data, does not mark the devices compliant.
- **Skipped:** the Intune Plan 1 capability was not detected, or no assigned compliance policy requires a device threat level or machine risk score, also when a connector is enabled (a connector can also feed app protection, which this check does not read). Existing connectors are listed. Also when data cannot be read.

**Needs:** Graph `subscribedSkus`, and Graph beta `deviceManagement/deviceCompliancePolicies` with assignments with `deviceThreatProtectionEnabled` and `advancedThreatProtectionRequiredSecurityLevel` (in v1.0 a Windows compliance policy does not return the first) and `deviceManagement/mobileThreatDefenseConnectors` (v1.0 has no `macEnabled`). A compliance policy that is not assigned, or that only excludes groups, is listed but not counted, because it applies to no device; `CAInventory.TenantId` (optional).

**Not proven:** whether the MTD app is installed and active on each device, or whether the heartbeat is recent enough. A compliance policy for another platform than Android, iOS, Windows or macOS counts as not covered. App protection policies with a threat level are not checked here, and neither is app protection use of the connector. Whether the assigned groups contain devices is not checked.
