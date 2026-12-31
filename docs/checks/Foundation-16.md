# Foundation-16: MFA for Azure management

Checks whether every enabled user has to use MFA (or an authentication strength) for the Windows Azure Service Management API (appId 797f4846-ba00-4fd7-ba43-dac1f8f63013). That app covers the Azure portal, the Microsoft Entra admin center and Azure Resource Manager, and through Azure Resource Manager also Azure PowerShell and Azure CLI. Microsoft recommends MFA for every user who reaches Azure management, because these tools can change subscription-wide settings, services and billing.

A policy on All resources without an exclusion for the app also counts. Microsoft Graph PowerShell is not covered by this app. The check judges the outcome per user, not the policy design.

**How to read the result**
- **Passed:** Every enabled user, member or guest, is covered by an enabled policy that targets the Windows Azure Service Management API directly or through All resources without excluding it, sets no narrowing condition, and requires MFA or an authentication strength with no OR alternative that bypasses it.
  - A user is covered when at least one such policy includes the user (all users, the user, a group the user is a transitive member of, a role the user actively holds, or the user's guest type) and does not exclude the user in one of those ways; Microsoft Learn: the exclude action overrides the include action in a policy.
  - The policies may target any users: one all-users policy, a policy per persona (members, guests, admins), numbered schemes or any other design passes when every user ends up covered.
  - A user is also covered by a policy that blocks Azure management at every sign-in: a block wins from every other policy. Without an MFA policy, blocks count only when they leave out nobody but the allowed accounts.
  - A user that no such policy covers is allowed only as a configured emergency account (`CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`) or as a holder of Directory Synchronization Accounts (Microsoft's Conditional Access templates exclude that role, as Identity-05 notes); the table lists them as Allowed.
  - A group that no longer exists includes and excludes nobody; the table shows it as a deleted group (see MP.CA.Inv.Foundation-05).
  - The summary says how many of how many users are covered.
  - The app is a group: it also holds the Azure portal, the Log Analytics API and the Application Insights API. Every one of them must be covered, by one policy or by several.
- **Investigate:** Every user is covered, but for some that depends on an application filter that leaves apps out or adds apps, and What If of Conditional Access does not say whether Azure management is in the policy. Such a filter matches the custom security attributes of an app when someone signs in ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-filter-for-applications)). When What If gives an answer for the app and for every known app of its group, the result is Passed or Failed. One app that the filter keeps out of every policy is enough for Failed.
- **Investigate:** The CA policies cannot be read. Also when nothing is left to judge: the only enabled users are emergency accounts that no counted policy covers.
  - A read that decides whether a user is covered fails (the users, the members of a group or the holders of a role), unless another user is proven not to be covered.
  - It is also Investigate when a policy includes or excludes the user's guest type only for specific external tenants, because the home tenant of a user is not on its user object: such a user never counts as covered.
  - Also when no emergency accounts are configured and every uncovered user holds a permanent Global Administrator assignment, because such a user may be an emergency account; the table lists them.
  - Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`.
- **Failed, one client app only:** When only a browser policy or only an apps policy covers the users, the fix adds a policy for the other client apps only if that policy already covers every user alone. Otherwise the fix is a new policy for all client apps, without a client-app condition. When the users cannot be read the result stays Failed, because no policy covers the other client app.
- **Failed:** No enabled policy meets the Passed condition for any user.
  - Report-only and disabled policies do not count.
  - Also Failed when no policy that counts holds one of the apps of the group, for example because the policy for all resources excludes the Azure portal or Microsoft Admin Portals. The summary names the app.
  - Also Failed when the only policies that would count also set a device platform, location, user, sign-in, service principal, insider or agent risk, device filter or authentication flow condition: such a policy applies to only part of the sign-ins and does not count.
  - Also Failed when only one of browsers and mobile apps and desktop clients has a policy: the summary names the client apps that are covered, and the fix is a new policy for the other client apps, with the emergency accounts left out. A browser policy and an apps policy count together.
  - The summary then says that no policy that is on requires MFA at every sign-in, and the table lists what narrows each one.
  - Also Failed when any other enabled user is not covered.
  - The summary says how many of how many users are covered; the table lists each uncovered user (the first 50, the raw data up to 500) with why: 'Not included', 'In' a policy 'but not for' an app of the group that it leaves open, or 'Excluded by' the policy and the user, group, role or guest type it excludes through.
  - The raw data has the longer reason.
  - A policy in report-only or off does not count.
  - When a policy that applies to only part of the sign-ins would cover such a user, the column 'Partly covered by' names it: the policy would cover them, but only for part of the sign-ins.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). `users` with id, userPrincipalName, displayName, userType, accountEnabled, onPremisesSyncEnabled, externalUserState and creationType (permission `User.Read.All`), read once per run and shared by the coverage checks.

`groups/{id}/transitiveMembers` (permission `Group.Read.All`) for each group that a qualifying policy includes or excludes, once per group and run; groups that only a narrowed or non-qualifying policy uses are not read, except the groups of a narrowed policy when a user is not covered, to name that policy.

`roleManagement/directory/roleAssignmentScheduleInstances` (or `roleManagement/directory/roleAssignments` in a tenant without Entra ID P2 or Governance) (permission `RoleManagement.Read.Directory`) for each role that a qualifying policy includes or excludes, and for Directory Synchronization Accounts when a user is not covered, once per role and run. When a user is not covered, `users/{id}` for the emergency accounts in `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn` (optional), and `directoryObjects/{id}` and `roleManagement/directory/roleDefinitions` for the names in the table.

Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Investigate.

**Not proven:** The result is a point-in-time view of the users, group members and role assignments at run time. Dynamic groups update with a processing delay, so a new user can be outside a group for a while. Eligible role assignments count only once activated, as Conditional Access sees them; administrative-unit scoped and custom roles are not supported by Conditional Access itself. Disabled accounts are not counted.

User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them. Guest types are recognized from the user object (userType, #EXT# in the user principal name, an external user state, creationType Invitation); B2B direct connect, service provider and other external users have no user object and are judged per guest type. Workload identities (service principals and agents) are out of scope.

Microsoft separately enforces MFA for Azure sign-ins (mandatory MFA, phase 1 for the portals, phase 2 for CLI, PowerShell and ARM write operations), which applies regardless of Conditional Access and ignores CA exclusions. A passing result here therefore shows the tenant's own policy, not whether MFA is enforced in practice; a failing result can still be covered by that enforcement.

Azure Data Lake is part of the group too (Microsoft Learn), but its app id is not known here. A policy that excludes only that app still counts.

Azure Government uses a different application (Azure Government Cloud Management API) and is not checked.
