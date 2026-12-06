Checks whether a mobile threat defense connector (e.g. Defender for Endpoint) is linked. Without a connector, the check only matters if a compliance policy actually uses device threat protection (`deviceThreatProtectionEnabled`); without that dependency it is skipped. If the license is missing it is skipped; if the endpoint cannot be read the result is Investigate.

**Review question:** Do you want to use the Defender connection as a CA signal?

**How to read the result**
- **Passed:** at least one mobile threat defense connector exists.
- **Skipped:** the Intune Plan 1 capability was not detected, or there is no connector and no compliance policy using device threat protection.
- **Investigate:** no connector exists although a compliance policy uses device threat protection, or the data could not be read.

**Needs:** Graph `subscribedSkus`, `deviceManagement/mobileThreatDefenseConnectors` and `deviceManagement/deviceCompliancePolicies`; `CAInventory.TenantId` (optional).

**Not proven:** connector health or a recent heartbeat.

<!--- Results --->
%TestResult%
