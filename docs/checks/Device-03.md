# Device-03: Compliance status of devices

Counts how many Intune-managed devices are compliant. Based solely on /deviceManagement/managedDevices (literally Intune's own complianceState), so only actually managed devices count. Every managed device that is not compliant can be blocked by a policy that requires a compliant device.

Microsoft and CIS give no percentage that is good enough. This check therefore fails on a device that is in use, not compliant and on a platform where a policy requires compliance. That line and the 30 days are this pack's own choice, not a norm.

**How to read the result**
- **Passed:** every managed device is compliant, or none of the others is a `noncompliant` device that was used in the last 30 days on a platform where a policy that is on requires a compliant device. One table lists the policies that require a compliant device, one the devices that are not compliant. A policy counts only when it targets Resources (formerly cloud apps), by name or with an application filter; a policy that targets an authentication context or user actions does not block every device.
- **Failed:** a device with state `noncompliant` synchronized in the last 30 days, and a policy that is on requires a compliant device on its platform.
  - The platform comes from the start of the operating system name (Windows, iOS or iPadOS, Android, macOS, Linux).
  - For a device with another or no operating system, a policy counts for certain only when it includes all platforms and excludes none.
  - A policy that offers another control with OR, such as MFA, terms of use or a custom control, does not count, because the user has another way in.
  - `inGracePeriod` does not count either: Microsoft keeps access open until the grace period ends.
  - The conclusion gives the compliant percentage, rounded down.
  - The device table lists the blocked devices first, says why each is or is not blocked and shows the first 50.
  - The raw data lists every one.
- **Skipped:** the Intune Plan 1 capability was not detected, or no Intune managed devices exist.
  - Also when nothing fails, but for a device that is in use or whose last sync is not known, and that a policy may require to be compliant, Intune gives no decided state (such as `unknown`, `error` or `conflict`), no known platform or no last sync date.
  - The table and the conclusion name what is missing.
  - Also when the license, device or policy data could not be read.

**Needs:** Graph `subscribedSkus`, `deviceManagement/managedDevices` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion).

The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when that decides this. When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Skipped.

Whether a group in the policy is empty is not judged here.

**Accounts of agents:**

- a policy for users never applies to the user account of an agent, and the other way round (Microsoft Learn).
- Microsoft Learn: an agent can only use a compliant device through a Windows 365 Cloud PC for Agents.
- So a policy that targets only accounts of agents never proves that a device is blocked.
- When a Cloud PC, or a Windows device without a model, is not compliant, the check is Skipped, because whether an agent works on it is not read.

**Not proven:** whether the user of the device is in scope of the policy; devices that are not managed by Intune are not counted.
