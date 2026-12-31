# Foundation-17: MFA for Microsoft Admin Portals

Checks whether every user who actively holds one of the 14 admin roles Microsoft names has to use MFA (or an authentication strength) for the Microsoft Admin Portals app group. The group covers the Exchange admin center, the Azure portal (and with it the Entra and Intune admin centers), the Microsoft 365 admin center (Office 365 Portal) and the Microsoft 365 Security and Compliance Center.

This is the setting of the Microsoft-managed policy "Multifactor authentication for admins accessing Microsoft Admin portals" and of the matching policy template. Microsoft creates that policy in report-only and turns it on itself no earlier than 30 days later unless you set it to Off; until then it protects nothing, so report-only does not count here. The check judges the outcome per admin, not the policy design.

**How to read the result**
- **Passed:** Every enabled user who actively holds one of the 14 admin roles (config/admin-roles.json, groups that hold a role expanded to their members) is covered by an enabled policy that targets Microsoft Admin Portals directly or through All resources without excluding it, sets no narrowing condition, and requires MFA or an authentication strength with no OR alternative that bypasses it.
  - A user is covered when at least one such policy includes the user (all users, the user, a group the user is a transitive member of, a role the user actively holds, or the user's guest type) and does not exclude the user in one of those ways; Microsoft Learn: the exclude action overrides the include action in a policy.
  - The policies may target any users: one all-users policy, a policy per persona (members, guests, admins), numbered schemes or any other design passes when every user ends up covered.
  - An admin is also covered by a policy that blocks the portals at every sign-in: a block wins from every other policy. Without an MFA policy, blocks count only when they leave out nobody but the allowed accounts.
  - A user that no such policy covers is allowed only as a configured emergency account (`CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`) or as a holder of Directory Synchronization Accounts (Microsoft's Conditional Access templates exclude that role, as Identity-05 notes); the table lists them as Allowed.
  - A group that no longer exists includes and excludes nobody; the table shows it as a deleted group (see MP.CA.Inv.Foundation-05).
  - The summary says how many of how many users are covered.
  - The table adds a Roles column with the listed roles each user holds.
  - Every one of the four portals must be covered, by one policy or by several.
- **Investigate:** Every admin is covered, but for some that depends on an application filter that leaves apps out or adds apps, and What If of Conditional Access does not say whether the admin portals are in the policy. Such a filter matches the custom security attributes of an app when someone signs in ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-filter-for-applications)). When What If gives an answer for all four portals, the result is Passed or Failed. One portal that the filter keeps out of every policy is enough for Failed.
- **Skipped:** The CA policies cannot be read, or the active holders of a listed role could not be read; the finding names those roles.
  - Also when the only active holders are emergency accounts or Directory Synchronization Accounts that no counted policy covers: nobody is left to judge.
  - The same goes for a read that decides whether a user is covered (the users, the members of a group or the holders of a role), unless another user is proven not to be covered.
  - It is also Skipped when a policy includes or excludes the user's guest type only for specific external tenants, because the home tenant of a user is not on its user object: such a user never counts as covered.
  - Also when no emergency accounts are configured and every uncovered user holds a permanent Global Administrator assignment, because such a user may be an emergency account; the table lists them.
  - Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`.
- **Failed, one client app only:** When only a browser policy or only an apps policy covers the users, the fix adds a policy for the other client apps only if that policy already covers every user alone. Otherwise the fix is a new policy for all client apps, without a client-app condition. When the role holders cannot be read the result stays Failed, because no policy covers the other client app.
- **Failed:** No enabled policy meets the Passed condition.
  - Report-only and disabled policies, including a Microsoft-managed policy that is not yet on, do not count.
  - Also Failed when no policy that counts holds one of the portals. The summary names it. Office 365 holds the Microsoft 365 admin center and the Security and Compliance Center, so a policy for all resources that excludes Office 365 leaves those two open.
  - Also Failed when the only policies that would count also set a device platform, location, user, sign-in, service principal, insider or agent risk, device filter or authentication flow condition: such a policy applies to only part of the sign-ins and does not count.
  - Also Failed when only one of browsers and mobile apps and desktop clients has a policy: the summary names the client apps that are covered, and the fix is a new policy for the other client apps, with the emergency accounts left out. A browser policy and an apps policy count together.
  - The summary then says that no policy that is on requires MFA at every sign-in, and the table lists what narrows each one.
  - Also Failed when any other admin is not covered.
  - The summary says how many of how many users are covered; the table lists each uncovered user (the first 50, the raw data up to 500) with why: 'Not included', 'In' a policy 'but not for' a portal that it leaves open, or 'Excluded by' the policy and the user, group, role or guest type it excludes through.
  - The raw data has the longer reason.
  - A policy in report-only or off does not count.
  - When a policy that applies to only part of the sign-ins would cover such a user, the column 'Partly covered by' names it: the policy would cover them, but only for part of the sign-ins.
  - The finding also names the roles with uncovered holders.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph); the admin-roles config list; `roleManagement/directory/roleAssignmentScheduleInstances` (or `roleManagement/directory/roleAssignments` in a tenant without Entra ID P2 or Governance) filtered per listed role (permission `RoleManagement.Read.Directory`), once per role and run, shared with Auth-19. `users` with id, userPrincipalName, displayName, userType, accountEnabled, onPremisesSyncEnabled, externalUserState and creationType (permission `User.Read.All`), read once per run and shared by the coverage checks.

`groups/{id}/transitiveMembers` (permission `Group.Read.All`) for each group that a qualifying policy includes or excludes, once per group and run; groups that only a narrowed or non-qualifying policy uses are not read, except the groups of a narrowed policy when a user is not covered, to name that policy.

`roleManagement/directory/roleAssignmentScheduleInstances` (permission `RoleManagement.Read.Directory`) for each role that a qualifying policy includes or excludes, and for Directory Synchronization Accounts when a user is not covered, once per role and run. When a user is not covered, `users/{id}` for the emergency accounts in `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn` (optional), and `directoryObjects/{id}` and `roleManagement/directory/roleDefinitions` for the names in the table. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** The result is a point-in-time view of the users, group members and role assignments at run time. Dynamic groups update with a processing delay, so a new user can be outside a group for a while. Eligible role assignments count only once activated, as Conditional Access sees them; administrative-unit scoped and custom roles are not supported by Conditional Access itself. Disabled accounts are not counted. Eligible group membership through PIM for Groups is not expanded; only current members of an assigned group are counted.

User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them. Guest types are recognized from the user object (userType, #EXT# in the user principal name, an external user state, creationType Invitation); B2B direct connect, service provider and other external users have no user object and are judged per guest type. Workload identities (service principals and agents) are out of scope.

Admins who hold only a role outside the list of 14 are not measured. Microsoft also enforces MFA on the Azure portal, Entra admin center, Intune admin center and Microsoft 365 admin center regardless of Conditional Access (mandatory MFA); that enforcement is separate from this policy and ignores CA exclusions. The group does not cover the backend services the portals call.
