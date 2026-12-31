# Foundation-09: Baseline MFA policy for all users

Checks whether every enabled user has to do MFA through an enabled CA policy that matches the Microsoft template "Require MFA for all users" in everything but its users: it targets All resources, sets no other condition, and requires MFA (or an authentication strength) without an OR alternative that bypasses it.

A policy narrowed by an application filter in include mode, device platforms, locations, user, sign-in, service principal, insider or agent risk (selecting every user, sign-in, service principal or agent risk level does not narrow), a device filter or authentication flows applies to only part of the sign-ins and does not count.

Client apps: a policy for browsers, or for mobile apps and desktop clients, counts together with one for the other kind: each user needs one of each. Each part can have its own users and exclusions. A policy for legacy clients only never counts.

The check judges the outcome per user, not the policy design. Foundation-07 separately inventories user exclusions.

**How to read the result**
- **Passed:** Every enabled user, member or guest, is covered by an enabled policy that targets All resources without excluded applications, sets no narrowing condition, and requires MFA or an authentication strength with no OR alternative that bypasses it.
  - A user is covered when at least one such policy includes the user (all users, the user, a group the user is a transitive member of, a role the user actively holds, or the user's guest type) and does not exclude the user in one of those ways; Microsoft Learn: the exclude action overrides the include action in a policy.
  - The policies may target any users: one all-users policy, a policy per persona (members, guests, admins), numbered schemes or any other design passes when every user ends up covered.
  - A user is also covered by a policy that blocks every sign-in to All resources, without conditions or excluded apps: a block wins from every other policy, so nobody gets in there without MFA. One MFA policy must still count.
  - A user that no such policy covers is allowed only as a configured emergency account (`CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`) or as a holder of Directory Synchronization Accounts (Microsoft's Conditional Access templates exclude that role, as Identity-05 notes); the table lists them as Allowed.
  - A group that no longer exists includes and excludes nobody; the table shows it as 'Group no longer exists (see MP.CA.Inv.Foundation-05)'.
  - The finding says how many of how many users are covered.
- **Investigate:** The CA policies cannot be read. Also when nothing is left to judge: the only enabled users are emergency accounts that no counted policy covers.
  - A read that decides whether a user is covered fails (the users, the members of a group or the holders of a role), unless another user is proven not to be covered.
  - It is also Investigate when a policy includes or excludes the user's guest type only for specific external tenants, because the home tenant of a user is not on its user object: such a user never counts as covered.
  - Also when no emergency accounts are configured and every uncovered user holds a permanent Global Administrator assignment, because such a user may be an emergency account; the table lists them.
  - Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`.
- **Failed, one client app only:** When only a browser policy or only an apps policy covers the users, the fix adds a policy for the other client apps only if that policy already covers every user alone. Otherwise the fix is a new policy for all client apps, without a client-app condition.
- **Failed:** No enabled policy targets All resources without a narrowing condition and requires MFA.
  - The table lists the MFA policies that were found and why each one does not count.
  - Also Failed when any other enabled user is not covered.
  - The finding says how many of how many users are covered; the table lists each uncovered user (the first 50, the raw data up to 500) with why: 'Not included', or 'Excluded by' the policy and the user, group, role or guest type it excludes through.
  - A policy in report-only or off does not count.
  - When a policy that applies to only part of the sign-ins would cover such a user, the table names it: the policies would cover them, but only for part of the sign-ins.
  - Also Failed when only policies that would count also exclude one or more applications, directly or through an application filter in exclude mode; the table lists each excluded application by name per policy, keywords such as Office 365 and Microsoft Admin Portals by their portal name, and the rule of an application filter.
  - Microsoft Learn asks for a baseline MFA policy targeting all users and all resources without any app exclusions; CIS Microsoft 365 Foundations Benchmark 5.2.2.2 asks the same.
  - Microsoft's Zero Trust Assessment (test 35001) asks to exclude Azure Rights Management Services; Microsoft Learn gives that only as a last resort for external users, so it still counts as an exclusion here.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph) and `servicePrincipals` (names of excluded applications). `users` with id, userPrincipalName, displayName, userType, accountEnabled, onPremisesSyncEnabled, externalUserState and creationType (permission `User.Read.All`), read once per run and shared by the coverage checks.

`groups/{id}/transitiveMembers` (permission `Group.Read.All`) for each group that a qualifying policy includes or excludes, once per group and run; groups that only a narrowed or non-qualifying policy uses are not read, except the groups of a narrowed policy when a user is not covered, to name that policy.

`roleManagement/directory/roleAssignmentScheduleInstances` (or `roleManagement/directory/roleAssignments` in a tenant without Entra ID P2 or Governance) (permission `RoleManagement.Read.Directory`) for each role that a qualifying policy includes or excludes, and for Directory Synchronization Accounts when a user is not covered, once per role and run.

When a user is not covered, `users/{id}` for the emergency accounts in `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn` (optional), and `directoryObjects/{id}` and `roleManagement/directory/roleDefinitions` for the names in the table. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Investigate.

**Not proven:** The result is a point-in-time view of the users, group members and role assignments at run time. Dynamic groups update with a processing delay, so a new user can be outside a group for a while.

Eligible role assignments count only once activated, as Conditional Access sees them; administrative-unit scoped and custom roles are not supported by Conditional Access itself. Disabled accounts are not counted. User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.

Guest types are recognized from the user object (userType, #EXT# in the user principal name, an external user state, creationType Invitation); B2B direct connect, service provider and other external users have no user object and are judged per guest type. Workload identities (service principals and agents) are out of scope.

Not proven either is whether an excluded application is covered by another MFA policy. The setting alone does not establish effective coverage.
