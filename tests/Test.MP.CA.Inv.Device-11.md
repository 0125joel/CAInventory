Compares per platform who falls under a CA policy that enforces app protection with who falls under an assigned app protection policy. Where Device-09 only checks whether a policy exists and whether something is assigned, this check counts whether the target audience is actually covered: a policy on all users next to a policy only assigned to a pilot group blocks everyone outside it on iOS and Android. The criterion isn't equality of groups but coverage in one direction, since broader policy than the CA scope is fine. Policies with 'one of the selected controls' don't count, except in the migration state where only approved client app remains as the alternative. Roles are expanded to the users who actively hold them. Disabled accounts are left out, because they cannot sign in.

**Review question:** Do all users of this CA policy fall under an app protection policy?

**How to read the result**
- **Passed:** every non-disabled CA policy that requires app protection has its measured target users inside an assigned app protection policy on each iOS and Android platform in scope. A policy that accepts an approved client app instead also needs that coverage.
- **Failed:** a combination has uncovered target users or no assigned protection. This includes a policy that accepts an approved client app instead, when its users are uncovered or no app protection policy is assigned for the platform. A policy and platform that could not be read does not hide this; the result says how many were not checked.
- **Skipped:** the Intune Plan 1 capability was not detected, no policy is on or in report-only that requires app protection, or the policies requiring app protection only target platforms other than iOS and Android. Also when data cannot be read for a policy and platform and no other one fails.
- **Investigate:** uncovered external users when the policy excludes guests only for a list of external tenants, because their home tenant decides and is not read.

A user whose guest type the policy excludes (internal guest, B2B collaboration guest or member) is left out, as Conditional Access does.

**Needs:** Graph `subscribedSkus`, `identity/conditionalAccess/policies`, `users` (with `accountEnabled`), `groups/{id}/transitiveMembers`, active role assignments for targeted roles (`roleManagement/directory/roleAssignmentScheduleInstances`, or `roleManagement/directory/roleAssignments` in a tenant without Entra ID P2 or Governance), and the iOS and Android `managedAppProtections` with assignments; `CAInventory.TenantId` (optional).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** nested group interpretation and collection completeness remain limitations. Whether an approved client app gives the same protection as app protection is not checked. Whether a disabled account is enabled again later is not judged. B2B direct connect users and service providers have no user object, so they are not counted. User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.

<!--- Results --->
%TestResult%
