# Device-03: Compliance state of managed devices

Counts how many Intune-managed devices are compliant. Based solely on /deviceManagement/managedDevices (literally Intune's own complianceState), so only actually managed devices count. A managed device that is not compliant can be blocked by a policy that requires a compliant device. In its grace period it still has access.

No source gives a percentage, and a blocked device means that the policy works. So this check only lists (Inventory, not a control). The 30 days are this pack's own choice, not a norm.

**How to read the result**
- **Skipped (Inventory, not a control):** the conclusion says how many managed devices are compliant, with the percentage, rounded down. When there are devices that a policy can block, it also says how many devices used in the last 30 days can be blocked, and for how many it is not known whether a policy blocks them. A tenant where every managed device is compliant shows the table of compliance states. A tenant without managed devices says so.
- **Policies that count:** one table lists the policies that require a compliant device, one the devices that are not compliant. A policy counts only when it targets Resources (formerly cloud apps), by name or with an application filter; a policy that targets an authentication context or user actions does not block every device.
- **Can be blocked:** a device with state `noncompliant` synchronized in the last 30 days, and a policy that is on requires a compliant device on its platform.
  - The platform comes from the start of the operating system name (Windows, iOS or iPadOS, Android, macOS, Linux).
  - For a device with another or no operating system, a policy counts for certain only when it includes all platforms and excludes none.
  - A policy with a device filter counts only for a device that the filter does not leave out. The check knows only that the device is not compliant.
  - A policy for users blocks the device only when the user of the device is in the policy's scope, judged with the rule of the coverage checks. A user outside the scope leaves the policy out for that device. A user that cannot be judged is not proven to be blocked.
  - A device without an assigned user is normal in Intune. It is blocked only by a policy for all users without any exclusion (no excluded user, group, role or guest). Otherwise it is not counted; the result names how many devices have no assigned user.
  - A policy that accepts a compliant or a hybrid joined device counts too, except for a Windows device that is hybrid joined: only Windows supports that (Microsoft Learn).
  - A policy that offers another control with OR, such as MFA, terms of use or a custom control, does not count, because the user has another way in.
  - `inGracePeriod` does not count either: Microsoft keeps access open until the grace period ends.
  - The device table lists the devices that a policy can block first, says why each is or is not blocked and shows the first 50.
  - The raw data lists every one.
- **Not known:** for a device in use, or whose last sync is not known, that a policy may require to be compliant, Intune gives no decided state (such as `unknown`, `error` or `conflict`), no known platform, no last sync date or, for a policy that also accepts a hybrid joined device, no join type. A device filter with a rule that this check cannot read also leaves a device not known; the table shows the rule. The table and the conclusion name what is missing.
- **Skipped:** the Intune Plan 1 capability was not detected.
- **Investigate:** the license, device or policy data could not be read.

**Needs:** Graph `subscribedSkus`, `deviceManagement/managedDevices` (beta, because v1.0 has no `joinType`; it also gives the `userId` of the device) and `identity/conditionalAccess/policies`, with the users (`User.Read.All`), groups (`Group.Read.All`) and role holders (`RoleManagement.Read.Directory`) that the scope of a policy needs; `CAInventory.TenantId` (optional, checked against the connected tenant).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion).

The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when that decides this. When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the device is listed as not known.

Whether a group in the policy is empty is not judged here.

**Accounts of agents:**

- a policy for users never applies to the user account of an agent, and the other way round (Microsoft Learn).
- Microsoft Learn: an agent can only use a compliant device through a Windows 365 Cloud PC for Agents.
- So a policy that targets only accounts of agents never proves that a device is blocked.
- When a Cloud PC, or a Windows device without a model, is not compliant, the device is listed as not known, because whether an agent works on it is not read.

**Not proven:** whether a sign-in meets the other conditions of the policy, such as a location (the result names those); devices that are not managed by Intune are not counted.

In the table, a device on a platform that a policy covers, but not for its user, says so: 'Policies for this platform do not cover its user'. A device without a user says 'Policies for this platform do not cover a device without a user'. A device on a platform that no policy covers says 'No policy for this platform'.
