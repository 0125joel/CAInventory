Counts how many Intune-managed devices are compliant. Based solely on /deviceManagement/managedDevices (literally Intune's own complianceState), so only actually managed devices count. Every managed device that is not compliant can be blocked by a policy that requires a compliant device. Microsoft and CIS give no percentage that is good enough. This check therefore fails on a device that is in use, not compliant and on a platform where a policy requires compliance. That line and the 30 days are this pack's own choice, not a norm.

**How to read the result**
- **Passed:** every managed device is compliant, or none of the others is a `noncompliant` device that was used in the last 30 days on a platform where a policy that is on requires a compliant device. The table lists the devices that are not compliant. A policy counts only when it targets Resources (formerly cloud apps); a policy that targets an authentication context or user actions does not block every device.
- **Failed:** a device with state `noncompliant` synchronized in the last 30 days, and a policy that is on requires a compliant device on its platform. The platform comes from the start of the operating system name (Windows, iOS or iPadOS, Android, macOS, Linux). For a device with another or no operating system, a policy counts for certain only when it includes all platforms and excludes none. A policy that offers another control with OR does not count, because the user has another way in. `inGracePeriod` does not count either: Microsoft keeps access open until the grace period ends. The summary gives the compliant percentage, rounded down; the table lists the blocked devices first and shows the first 50, the raw data below lists every one.
- **Skipped:** the Intune Plan 1 capability was not detected, or no Intune managed devices exist. Also when nothing fails, but for a device that is in use or whose last sync is not known, and that a policy may require to be compliant, Intune gives no decided state (such as `unknown`, `error` or `conflict`), no known platform or no last sync date. The result names what is missing. Also when the license, device or policy data could not be read.

**Needs:** Graph `subscribedSkus`, `deviceManagement/managedDevices` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion). The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when that decides this. When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Skipped. Whether a group in the policy is empty is not judged here.

**Accounts of agents:** a policy for users never applies to the user account of an agent, and the other way round (Microsoft Learn). Microsoft Learn: an agent can only use a compliant device through a Windows 365 Cloud PC for Agents. So a policy that targets only accounts of agents never proves that a device is blocked. When a Cloud PC, or a Windows device without a model, is not compliant, the check is Skipped, because whether an agent works on it is not read.

**Not proven:** whether the user of the device is in scope of the policy; devices that are not managed by Intune are not counted.

## How to fix

1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Devices** > **All devices** and open a device from the table. **Device compliance** shows which setting is not met.
2. Solve it on the device, for example with an update or by turning on encryption. Then let the device sync.
3. If many devices fail on the same setting, look at the setting: is it right, and did people get enough time?
4. Remove devices that nobody uses any more.

Do this before you extend the policy that requires a compliant device to more people.

See [Monitor device compliance](https://learn.microsoft.com/en-us/intune/device-security/compliance/monitor-policy).

<!--- Results --->
%TestResult%
