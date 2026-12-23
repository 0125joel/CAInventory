Compares per platform who falls under a CA policy that enforces app protection with who falls under an assigned app protection policy. Where Device-09 only checks whether a policy exists and whether something is assigned, this check counts whether the target audience is actually covered: a policy on all users next to a policy only assigned to a pilot group blocks everyone outside it on iOS and Android. The criterion isn't equality of groups but coverage in one direction, since broader policy than the CA scope is fine. Policies with 'one of the selected controls' don't count, except in the migration state where only approved client app remains as the alternative. Roles are expanded to the users who actively hold them. Disabled accounts are left out, because they cannot sign in.

**Review question:** Do all users of this CA policy fall under an app protection policy?

**How to read the result**
- **Passed:** every non-disabled CA policy that requires app protection has its measured target users inside an assigned app protection policy on each iOS and Android platform in scope. A policy that accepts an approved client app instead also needs that coverage.
- **Failed:** a combination has uncovered target users. Without an assigned app protection policy that is every enabled user in scope. This includes a policy that accepts an approved client app instead, when its users are uncovered. What could not be read does not hide this: a user counts as uncovered when the policy certainly applies and no app protection policy can cover the user, also when another group or role is unread. The result says what was not checked.
- **Skipped:** the Intune Plan 1 capability was not detected, no policy is on or in report-only that requires app protection, or the policies requiring app protection apply to nobody or only target platforms other than iOS and Android. Also when data cannot be read that can change the result and no gap is proven.
- **Investigate:** uncovered external users when the policy includes or excludes guests only for a list of external tenants, because their home tenant decides and is not read.

A user whose guest type the policy excludes (internal guest, B2B collaboration guest or member) is left out, and one whose guest type it includes is counted, as Conditional Access does.

**Needs:** Graph `subscribedSkus`, `identity/conditionalAccess/policies`, `users` (with `accountEnabled`), `groups/{id}/transitiveMembers`, active role assignments for targeted roles (`roleManagement/directory/roleAssignmentScheduleInstances`, or `roleManagement/directory/roleAssignments` in a tenant without Entra ID P2 or Governance), and the iOS and Android `managedAppProtections` with assignments; `CAInventory.TenantId` (optional).

**A policy that applies to nobody** does not count: everything it includes is None, a custom or deleted role, or a user, group, role or guest type that it also excludes (Microsoft Learn: None selects no users, and an exclusion overrides an inclusion). A policy without an enabled user in scope, for example with an empty group, does not count either. External users without an account in the tenant are not seen (see Not proven).

**Accounts of agents:** a policy for users never applies to the user account of an agent, and the other way round (Microsoft Learn). A policy that targets only accounts of agents blocks no person, so it does not count here.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When something that decides the result cannot be read or was not returned (a role definition, the user conditions of the policy, or which accounts belong to agents), the check is Skipped.

**Not proven:** nested group interpretation and collection completeness remain limitations. Whether an approved client app gives the same protection as app protection is not checked. Whether a disabled account is enabled again later is not judged. B2B direct connect users and service providers have no user object, so they are not counted. User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.

## How to fix

The table shows per policy and platform which users have no app protection policy. Those users are blocked, or will be once the policy is on.

1. In the [Microsoft Intune admin center](https://intune.microsoft.com), go to **Apps** > **Protection** and open the policy for iOS/iPadOS or Android.
2. Under **Assignments**, include the missing users. The simplest is to assign it to the same groups as the Conditional Access policy.
3. Check excluded groups: someone in an excluded group does not get the policy.

**People should not fall under the requirement:** exclude them from the Conditional Access policy instead.

**No app protection policy is assigned for the platform:** create one, choose the apps and assign it. This also goes for a policy that accepts an approved client app instead.

**Investigate:** the policy excludes guests of a list of tenants only, and this check cannot read the home tenant of a guest. Compare the guests in the table with that list, or exclude guests of all external organizations.

**Guests:** an external user usually cannot meet this requirement. `MP.CA.Inv.Identity-24` checks that you do not ask it of them.

See [Create app protection policies](https://learn.microsoft.com/en-us/intune/app-management/protection/create-policy).

<!--- Results --->
%TestResult%
