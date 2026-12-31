# Device-09: App protection policy as a CA dependency

The Conditional Access control 'Require app protection policy' only works together with app protection policy from Intune. If that policy doesn't exist, or is assigned to nobody, no user can satisfy the control and everyone it applies to gets blocked. In the portal, an unassigned policy looks like it's handled. The check reads the iOS and Android policies separately, since only there does it show whether a policy is actually assigned.

**How to read the result**
- **Passed:** the tables list the policies that require app protection, and each iOS and Android app protection policy with its assignment and deployed apps. For iOS and Android apart: when a CA policy that is not off requires app protection there, an app protection policy for that platform is assigned and has apps. App protection policies that are not assigned or have no apps are listed next to a filled one: they protect nobody, but nobody is blocked by them.
- **Failed:** a CA policy requires app protection on iOS or Android, and no app protection policy for that platform is assigned and has apps. An app protection policy is for one platform, so one for iOS does not help Android. A policy whose assignment is not known on one platform does not hide a gap on the other. An empty or unassigned policy beside a filled one for the same platform does not fail.
- **Skipped:** the Intune Plan 1 capability was not detected, or there are no protection policies and no such CA policies. Also when no CA policy that is on or in report-only, and applies to anybody, requires app protection: nothing to judge, even when an app protection policy exists. Also when data cannot be read. Also when a policy exposes no assignment state or no deployed-app count and no gap is proven. A value that is not returned shows as `Not known` in the table. A skip with nothing in the tenant to judge is marked Nothing to judge (V7, 26 December 2026), so a rollout wave does not wait for it.
- **Investigate:** a policy that requires app protection has a state that this pack does not know, and that decides the result.

A CA policy counts as requiring app protection when the user cannot meet the grant another way: the operator is AND, or app protection is the only control. With OR and another control (including an authentication strength, terms of use or a custom authentication factor) it does not count.

**Needs:** Graph `subscribedSkus`, `identity/conditionalAccess/policies`, `deviceAppManagement/iosManagedAppProtections` and `androidManagedAppProtections`; `CAInventory.TenantId` (optional).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion).

The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when that decides this. When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Skipped.

Whether a group in the policy is empty is not judged here.

**Platforms:** a policy that does not reach iOS or Android does not count, because the check reads only the app protection policies for those two.

**Authentication context:** a policy for only an authentication context does not count. It applies when an app or action asks for that context, such as a SharePoint site or a role activation in PIM, so a normal sign-in never meets it. The result names it. Do not exclude users or platforms from such a policy without another policy for the same context: when no policy applies, the context is granted without a control ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity-platform/developer-guide-conditional-access-authentication-context)).

**Accounts of agents:** a policy for users never applies to the user account of an agent, and the other way round (Microsoft Learn). A policy that targets only accounts of agents blocks no person, so it does not count here.

**Not proven:** assignment coverage of the CA audience; that is a separate check.
