# Condition-07: Device code flow blocked

Checks whether device code flow is blocked on all resources for every enabled user, by enabled CA policies that use the authentication flows condition. Device code flow is a high-risk method that can be part of a phishing attack, and Microsoft recommends blocking it wherever possible. Authentication transfer is checked by MP.CA.Inv.Condition-13. A device code policy on all resources should exclude the Device Registration Service. The check judges the outcome per user, not the policy design.

**How to read the result**
- **Passed:**
  - Every enabled user, member or guest, is covered by an enabled policy that has device code flow in its authentication flows condition, targets all resources and blocks access.
  - A user whom a policy blocks at every sign-in, on all resources and without any condition, is covered too: a block wins from every other policy (Microsoft Learn). The table shows that policy, and the steps never add people to it.
  - A browser policy and an apps policy that block device code flow together count together, per client app. A policy for legacy clients only never counts.
  - When a counted policy excludes applications, the summary says the block holds on all resources except the excluded applications, and the facts name them. Only when no policy without such an exclusion covers every user alone; a policy that excludes only the Device Registration Service counts as all resources.
  - A user is covered when at least one such policy includes the user (all users, the user, a group the user is a transitive member of, a role the user actively holds, or the user's guest type) and does not exclude the user in one of those ways; Microsoft Learn: the exclude action overrides the include action in a policy.
  - The policies may target any users: one all-users policy, a policy per persona (members, guests, admins), numbered schemes or any other design passes when every user ends up covered.
  - A user that no such policy covers is allowed only as a configured emergency account (`CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`) or as a holder of Directory Synchronization Accounts (Microsoft's Conditional Access templates exclude that role, as Identity-05 notes); the table lists them as Allowed.
  - A group that no longer exists includes and excludes nobody; the table shows it as 'Group no longer exists (see MP.CA.Inv.Foundation-05)'.
  - A fact says how many of how many users are covered.
  - When a policy that counts excludes single applications other than the Device Registration Service, a fact says so and points to MP.CA.Inv.Foundation-12, which judges those exclusions.
  - A policy that excludes `Office365` does not count, because that also excludes Exchange Online, SharePoint Online and Teams.
- **Failed:**
  - No enabled policy blocks device code flow on all resources.
  - The summary says whether device code flow is unrestricted, only covered by report-only or disabled policies, or only blocked for a narrow scope.
  - Also Failed when the only policies that would count also set a device platform, location, user, sign-in, service principal, insider or agent risk or device filter condition: such a policy applies to only part of the sign-ins and does not count.
  - Also Failed when only one client app has a policy: the summary names the other client app, and the fix is a new policy for it, with the emergency accounts left out.
  - The authentication flows condition is the point of this check and is allowed.
  - The summary then says that the policies apply only to part of the sign-ins, and the table lists what narrows each one.
  - Also Failed when any other enabled user is not covered.
  - The summary says how many of how many users are covered; the table lists each uncovered user (the first 50, the raw data up to 500) with why: 'Not included by any policy that meets this check', or 'Excluded by' the policy and the user, group, role or guest type it excludes through.
  - A policy in report-only or off does not count.
  - When a policy that applies to only part of the sign-ins would cover such a user, the table names it: the policies would cover them, but only for part of the sign-ins.
- **Investigate:** A read that decides whether a user is covered fails (the users, the members of a group or the holders of a role), unless another user is proven not to be covered.
  - It is also Investigate when a policy includes or excludes the user's guest type only for specific external tenants, because the home tenant of a user is not on its user object: such a user never counts as covered.
  - Also when no emergency accounts are configured and every uncovered user holds a permanent Global Administrator assignment, because such a user may be an emergency account; the table lists them.
  - Also when the policies could not be read.
  - Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`.
- **Failed, one client app only:** When only a browser policy or only an apps policy covers the users, the fix adds a policy for the other client apps only if that policy already covers every user alone. Otherwise the fix is a new policy for all client apps, without a client-app condition.

**Needs:**

- Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). `users` with id, userPrincipalName, displayName, userType, accountEnabled, onPremisesSyncEnabled, externalUserState and creationType (permission `User.Read.All`), read once per run and shared by the coverage checks. `groups/{id}/transitiveMembers` (permission `Group.Read.All`) for each group that a qualifying policy includes or excludes, once per group and run; groups that only a narrowed or non-qualifying policy uses are not read, except the groups of a narrowed policy when a user is not covered, to name that policy. `roleManagement/directory/roleAssignmentScheduleInstances` (or `roleManagement/directory/roleAssignments` in a tenant without Entra ID P2 or Governance) (permission `RoleManagement.Read.Directory`) for each role that a qualifying policy includes or excludes, and for Directory Synchronization Accounts when a user is not covered, once per role and run.
- When a user is not covered, `users/{id}` for the emergency accounts in `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn` (optional), and `directoryObjects/{id}` and `roleManagement/directory/roleDefinitions` for the names in the table.
- Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Investigate.

**Not proven:**

- The result is a point-in-time view of the users, group members and role assignments at run time.
- Dynamic groups update with a processing delay, so a new user can be outside a group for a while.
- Eligible role assignments count only once activated, as Conditional Access sees them; administrative-unit scoped and custom roles are not supported by Conditional Access itself.
- Disabled accounts are not counted.
- User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.
- Guest types are recognized from the user object (userType, #EXT# in the user principal name, an external user state, creationType Invitation); B2B direct connect, service provider and other external users have no user object and are judged per guest type.
- Workload identities (service principals and agents) are out of scope.
- Whether a legitimate device code use such as the Device Registration Service is exempted.
