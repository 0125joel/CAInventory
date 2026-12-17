Counts the Entra device objects and the Intune managed devices. Baseline context for device-based CA controls (require compliant/hybrid device).

**How to read the result**
- **Passed:** both lists could be read. The finding shows the number of Entra devices and Intune managed devices.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `devices` and `deviceManagement/managedDevices`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** compliance or enrollment health; the test only counts the devices.

<!--- Results --->
%TestResult%
