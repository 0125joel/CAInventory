The Conditional Access control 'Require app protection policy' only works together with app protection policy from Intune. If that policy doesn't exist, or is assigned to nobody, no user can satisfy the control and everyone it applies to gets blocked. In the portal, an unassigned policy looks like it's handled. The check reads the iOS and Android policies separately, since only there does it show whether a policy is actually assigned.

**How to read the result**
- **Passed:** the table lists each iOS and Android app protection policy with its assignment and deployed apps. No non-disabled CA policy requiring app protection lacks an assigned protection with deployed apps. App protection policies that are not assigned or have no apps are listed next to a filled one: they protect nobody, but nobody is blocked by them.
- **Failed:** such a CA policy exists, every protection reports whether it is assigned, and no assigned protection has deployed apps (or none is assigned). This is judged before a missing deployed-app count is considered. A single empty or unassigned policy beside a filled one does not fail.
- **Skipped:** the Intune Plan 1 capability was not detected, or there are no protection policies and no such CA policies. Also when data cannot be read. Also when a policy exposes no assignment state or no deployed-app count and no gap is proven. A value that is not returned shows as `Not known` in the table.

A CA policy counts as requiring app protection when the user cannot meet the grant another way: the operator is AND, or app protection is the only control. With OR and another control (including an authentication strength, terms of use or a custom authentication factor) it does not count.

**Needs:** Graph `subscribedSkus`, `identity/conditionalAccess/policies`, `deviceAppManagement/iosManagedAppProtections` and `androidManagedAppProtections`; `CAInventory.TenantId` (optional).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion). The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when that decides this. When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Skipped. Whether a group in the policy is empty is not judged here.

**Accounts of agents:** a policy for users never applies to the user account of an agent, and the other way round (Microsoft Learn). A policy that targets only accounts of agents blocks no person, so it does not count here.

**Not proven:** assignment coverage of the CA audience; that is a separate check.

## How to fix

1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Apps** > **Protection**.
2. Create a policy for iOS/iPadOS and one for Android, or open the one in the table.
3. Under **Apps**, choose the apps, for example **Core Microsoft Apps**. A policy without apps protects nothing.
4. Under **Assignments**, include the users that the Conditional Access policy applies to.

Users are blocked until this is done. If that is a problem now, set the Conditional Access policy to Report-only for the moment.

See [Create app protection policies](https://learn.microsoft.com/en-us/intune/app-management/protection/create-policy).

<!--- Results --->
%TestResult%
