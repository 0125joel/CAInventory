Checks that every assigned compliance policy that requires a device threat level gets its threat data: a mobile threat defense connector (e.g. Defender for Endpoint) must be Enabled with that platform turned on. Not set up and Unavailable connectors block threat messages, and Intune ignores the compliance state of an Unresponsive partner.

**Review question:** Do you want to use the Defender connection as a CA signal?

**How to read the result**
- **Passed:** every assigned compliance policy that requires a device threat level gets threat data from a connector that is Enabled with that policy's platform turned on (`androidEnabled`, `iosEnabled`, `windowsEnabled`, `macEnabled`). Also Passed when a connector is enabled and no compliance policy uses a threat level yet.
- **Failed:** an assigned compliance policy requires a device threat level, but no Enabled connector has its platform turned on. Without partner data Intune either does not enforce the threat level or, when the connector requires partner data, does not mark the devices compliant.
- **Skipped:** the Intune Plan 1 capability was not detected, or no compliance policy requires a device threat level and no connector is enabled. Existing connectors are listed. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `subscribedSkus`, and Graph beta `deviceManagement/deviceCompliancePolicies` with assignments (in v1.0 a Windows compliance policy does not return `deviceThreatProtectionEnabled`) and `deviceManagement/mobileThreatDefenseConnectors` (v1.0 has no `macEnabled`). A compliance policy that is not assigned is listed but not counted, because it applies to no device; `CAInventory.TenantId` (optional).

**Not proven:** whether the MTD app is installed and active on each device, or whether the heartbeat is recent enough. A compliance policy for another platform than Android, iOS, Windows or macOS counts as not covered. App protection policies with a threat level are not checked here. Whether the assigned groups contain devices is not checked.

<!--- Results --->
%TestResult%
