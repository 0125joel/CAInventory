Counts how many Intune-managed devices are compliant. Based solely on /deviceManagement/managedDevices (literally Intune's own complianceState), so only actually managed devices count. Gap when no managed device is compliant: a policy requiring a compliant device would then lock out every user.

**How to read the result**
- **Passed:** at least one Intune managed device has compliance state `compliant`.
- **Failed:** no managed device is compliant.
- **Skipped:** the Intune Plan 1 capability was not detected, or no Intune managed devices exist.
- **Investigate:** the license or device data could not be read.

**Needs:** Graph `subscribedSkus` and `deviceManagement/managedDevices`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** that every device is compliant; the criterion does not require it.

<!--- Results --->
%TestResult%
