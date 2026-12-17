Counts how many Intune-managed devices are compliant. Based solely on /deviceManagement/managedDevices (literally Intune's own complianceState), so only actually managed devices count. Every managed device that is not compliant can be blocked by a policy that requires a compliant device. Microsoft gives no percentage that is good enough, so this check does not fail: it passes only when every managed device is compliant and otherwise asks for review, with the compliant percentage and the devices that are not compliant.

**How to read the result**
- **Passed:** every Intune managed device has compliance state `compliant`.
- **Investigate:** one or more managed devices are not compliant (any state other than `compliant`, such as `noncompliant`, `inGracePeriod` or `unknown`). The summary gives the compliant percentage, rounded down, and the table lists the devices that are not compliant with name, platform and state; it shows the first 50, the raw data below lists every one.
- **Skipped:** the Intune Plan 1 capability was not detected, or no Intune managed devices exist. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `subscribedSkus` and `deviceManagement/managedDevices`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** which of the devices that are not compliant are actually in scope of a policy that requires a compliant device, or whether they are still in use; devices that are not managed by Intune are not counted. Microsoft gives no target percentage, so there is no Failed.

<!--- Results --->
%TestResult%
