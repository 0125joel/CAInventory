Counts how many Intune-managed devices are compliant. Based solely on /deviceManagement/managedDevices (literally Intune's own complianceState), so only actually managed devices count. Every managed device that is not compliant can be blocked by a policy that requires a compliant device. Microsoft and CIS give no percentage that is good enough. This check therefore fails on a device that is in use, not compliant and on a platform where a policy requires compliance. That line and the 30 days are this pack's own choice, not a norm.

**How to read the result**
- **Passed:** every managed device is compliant, or none of the others is a `noncompliant` device that was used in the last 30 days on a platform where a policy that is on requires a compliant device. The table lists the devices that are not compliant.
- **Failed:** a device with state `noncompliant` synchronized in the last 30 days, and a policy that is on requires a compliant device on its platform. A policy that offers another control with OR does not count, because the user has another way in. `inGracePeriod` does not count either: Microsoft keeps access open until the grace period ends. The summary gives the compliant percentage, rounded down; the table lists the blocked devices first and shows the first 50, the raw data below lists every one.
- **Skipped:** the Intune Plan 1 capability was not detected, or no Intune managed devices exist. Also when Intune reports no decided state (such as `unknown`, `error` or `conflict`) for a device in use that a policy requires to be compliant, and nothing else fails, or when the license, device or policy data could not be read.

**Needs:** Graph `subscribedSkus`, `deviceManagement/managedDevices` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** whether the user of the device is in scope of the policy; devices that are not managed by Intune are not counted.

<!--- Results --->
%TestResult%
