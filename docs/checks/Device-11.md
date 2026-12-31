# Device-11: App protection policy coverage across the CA target audience

Compares per platform who falls under a CA policy that enforces app protection with who falls under an assigned app protection policy. Where Device-09 only checks whether a policy exists and whether something is assigned, this check counts whether the target audience is actually covered: a policy on all users next to a policy only assigned to a pilot group blocks everyone outside it on iOS and Android.

The criterion isn't equality of groups but coverage in one direction, since broader policy than the CA scope is fine. Policies with 'one of the selected controls' don't count, except in the migration state where only approved client app remains as the alternative. Such a policy still works, but since June 30, 2026 it can only be turned off or deleted (Microsoft Learn, migrate approved client app), so the steps replace it instead of changing it.

Roles are expanded to the users who actively hold them. Disabled accounts are left out, because they cannot sign in.

**Review question:** Do all users of this CA policy fall under an app protection policy?

**How to read the result**
- **Passed:** every non-disabled CA policy that requires app protection has its measured target users inside an assigned app protection policy on each iOS and Android platform in scope, and each of them has a license with Microsoft Intune. A policy that accepts an approved client app instead also needs that coverage.
- **Failed:** a combination has uncovered target users. A user without a license with Microsoft Intune is one, because app protection does not work for them (Microsoft Learn); the result names these users. Without an assigned app protection policy that is every enabled user in scope. This includes a policy that accepts an approved client app instead, when its users are uncovered. What could not be read does not hide this: a user counts as uncovered when the policy certainly applies and no app protection policy can cover the user, also when another group or role is unread. The finding says what was not checked.
- **Skipped:** the Intune Plan 1 capability was not detected, no policy is on or in report-only that requires app protection, or the policies requiring app protection apply to nobody or only target platforms other than iOS and Android. Also when data cannot be read that can change the result and no gap is proven. A skip with nothing in the tenant to judge is marked Nothing to judge (V7, 26 December 2026), so a rollout wave does not wait for it.
- **Investigate:** uncovered external users when the policy includes or excludes guests only for a list of external tenants, because their home tenant decides and is not read. Also when a user is reached only through an app protection assignment with a device filter (Microsoft Learn: a filter limits the policy to managed or unmanaged devices), so it is not decided whether they reach the user; the table names these users. Each assignment counts on its own, also inside one policy: a user in a group with a filter and in no other assignment is Investigate, and a user in a group without a filter is covered. A filter only narrows: a user with no assignment at all stays Failed. Also when a policy has a state or an operator that this pack does not know, and that decides the result.

A user whose guest type the policy excludes (internal guest, B2B collaboration guest or member) is left out, and one whose guest type it includes is counted, as Conditional Access does.

**Needs:** Graph `subscribedSkus` (also to see which licenses hold Intune), `identity/conditionalAccess/policies`, `users` (with `accountEnabled` and `assignedLicenses`), `groups/{id}/transitiveMembers`, active role assignments for targeted roles (`roleManagement/directory/roleAssignmentScheduleInstances`, or `roleManagement/directory/roleAssignments` in a tenant without Entra ID P2 or Governance), and the iOS and Android `managedAppProtections` with assignments (beta, because only beta returns the device filter of an assignment); `CAInventory.TenantId` (optional).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion). A policy without an enabled user in scope, for example with an empty group, does not count either. External users without an account in the tenant are not seen (see Not proven).

**Accounts of agents:** a policy for users never applies to the user account of an agent, and the other way round (Microsoft Learn). A policy that targets only accounts of agents blocks no person, so it does not count here.

**Authentication context:** a policy for only an authentication context does not count. It applies when an app or action asks for that context, such as a SharePoint site or a role activation in PIM, so a normal sign-in never meets it. The result names it. Do not exclude users or platforms from such a policy without another policy for the same context: when no policy applies, the context is granted without a control ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity-platform/developer-guide-conditional-access-authentication-context)).

**Custom roles:**

- Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody.
- The same goes for a role that no longer exists.
- The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts.
- When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Skipped.

**Not proven:** nested group interpretation and collection completeness remain limitations. Whether an approved client app gives the same protection as app protection is not checked. Whether a disabled account is enabled again later is not judged. B2B direct connect users and service providers have no user object, so they are not counted. User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.
