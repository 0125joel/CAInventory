Checks that every assigned compliance policy that requires a device threat level gets its threat data: a mobile threat defense connector (e.g. Defender for Endpoint) must be Enabled with that platform turned on. Not set up and Unavailable connectors block threat messages, and Intune ignores the compliance state of an Unresponsive partner.

**Review question:** Do you want to use the Defender connection as a CA signal?

**How to read the result**
- **Passed:** every assigned compliance policy that requires a device threat level gets threat data from a connector that is Enabled with that policy's platform turned on (`androidEnabled`, `iosEnabled`, `windowsEnabled`, `macEnabled`).
- **Failed:** an assigned compliance policy requires a device threat level, but no Enabled connector has its platform turned on. Without partner data Intune either does not enforce the threat level or, when the connector requires partner data, does not mark the devices compliant.
- **Skipped:** the Intune Plan 1 capability was not detected, or no assigned compliance policy requires a device threat level, also when a connector is enabled (a connector can also feed app protection, which this check does not read). Existing connectors are listed. Also when data cannot be read.

**Needs:** Graph `subscribedSkus`, and Graph beta `deviceManagement/deviceCompliancePolicies` with assignments (in v1.0 a Windows compliance policy does not return `deviceThreatProtectionEnabled`) and `deviceManagement/mobileThreatDefenseConnectors` (v1.0 has no `macEnabled`). A compliance policy that is not assigned is listed but not counted, because it applies to no device; `CAInventory.TenantId` (optional).

**Not proven:** whether the MTD app is installed and active on each device, or whether the heartbeat is recent enough. A compliance policy for another platform than Android, iOS, Windows or macOS counts as not covered. App protection policies with a threat level are not checked here, and neither is app protection use of the connector. Whether the assigned groups contain devices is not checked.

## How to fix

1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Tenant administration** > **Connectors and tokens** > **Mobile Threat Defense**.
2. Add the connector, or open it. For Microsoft Defender for Endpoint, also turn on the connection with Intune in the Defender portal.
3. Turn on the connection for the platforms that the result names.
4. Check the status. It should be **Enabled** and have a recent synchronization.

**You do not use threat levels:** remove the threat level from the compliance policy.

See [Enable the Mobile Threat Defense connector](https://learn.microsoft.com/en-us/intune/device-security/mobile-threat-defense/enable-connector).

<!--- Results --->
%TestResult%
