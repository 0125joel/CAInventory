Counts the Entra device objects and the Intune managed devices. Baseline context for device-based CA controls (require compliant/hybrid device).

**How to read the result**
- **Passed:** both the Entra devices and the Intune managed devices could be read and counted.
- **Investigate:** either device list could not be read.

**Needs:** Graph `devices` and `deviceManagement/managedDevices`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** compliance; this is an inventory only.

<!--- Results --->
%TestResult%
