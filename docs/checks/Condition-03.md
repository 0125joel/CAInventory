# Condition-03: Sign-in frequency for administrators

Summarizes the session controls from the CA policies (sign-in frequency, persistent browser, app enforced restrictions, cloud app security) and judges them for administrators. Those controls determine how long a session stays valid: too tight causes prompt fatigue, too loose undermines the benefit. Microsoft Learn gives no number for administrators; it has a template for unmanaged devices (sign-in frequency of 1 hour, never persistent).

Microsoft's Zero Trust Assessment (test 21825) decides the limit: a sign-in frequency of at most 4 hours for privileged roles, and 24 hours without Entra ID P2. CIS Microsoft 365 Foundations Benchmark v7.0.0 (5.2.2.4) asks for at most 4 hours and a browser session that is never persistent.

The check judges the outcome per administrator, not the policy design.

**How to read the result**
- **Passed:**
  - Every enabled user who actively holds one of the 14 roles in `config/admin-roles.json` (groups that hold a role expanded to their members) is covered by an enabled policy with a sign-in frequency within the limit, and by an enabled policy that never keeps the browser session (**Persistent browser session** on **Never persistent**). Both can be in one policy.
  - Nobody actively holds one of these roles, besides the accounts that are left out on purpose, and every role could be read.
  - A user whom a policy blocks at every sign-in, on all resources and without any condition, is covered too: a block wins from every other policy (Microsoft Learn). The table shows that policy, and the steps never add people to it.
  - The limit is 4 hours, or 24 hours when the tenant has no Entra ID P2.
  - A sign-in frequency is within the limit when it is `everyTime`, or in hours up to the limit, or in days times 24 up to the limit; a value or type that is missing does not count.
  - A counting policy is enabled, applies to browser sign-ins, to mobile apps and desktop clients, or to both, includes All resources, sets no narrowing condition (platform, location, risk, device filter, authentication flow) and does not block. A browser policy and an apps policy count together: each client app needs its own policy with a sign-in frequency within the limit. A policy for legacy clients only never counts.
  - Excluded applications do not disqualify a policy, but a fact says how many counting policies exclude applications, by name or with an application filter. The limit does not hold for those applications.
  - A user is covered when at least one counting policy includes the user (all users, the user, a group the user is a transitive member of, a role the user actively holds, or the user's guest type) and does not exclude the user in one of those ways; Microsoft Learn: the exclude action overrides the include action in a policy.
  - The policies may target any users: one all-users policy, a policy per persona or any other design passes when every administrator ends up covered.
  - A user that no counting policy covers is allowed only as a configured emergency account (`CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`) or as a holder of Directory Synchronization Accounts; the table lists them as Allowed.
  - The finding lists every policy that sets a session control, with the column Counted: Yes (for a part: 'Yes, for browsers'), or why not ('No, the policy is not on', 'No, longer than N hours', 'No, only part of the sign-ins', 'No, not all resources', 'No, no sign-in frequency', 'No, the interval is not known').
  - Policies that are off or report-only are listed but never counted.
  - For the browser session a policy for only browsers is enough, because the setting does nothing in apps.
- **Failed:**
  - No enabled policy has one of the session controls.
  - Also when no enabled policy that covers all resources has a sign-in frequency within the limit.
  - Also when the only policies that would count are narrowed to part of the sign-ins; the table then lists what narrows each one.
  - Also when only browsers, or only mobile apps and desktop clients, have a policy within the limit; the fix is a new policy for the other client apps.
  - Also when the sign-in frequency is right, but the browser session of an administrator can stay after the browser is closed.
  - Also when any administrator is not covered; the summary says how many of how many users are covered, and the table lists each uncovered user with why ('Not included by any policy that meets this check', or 'Excluded by' the policy and the user, group, role or guest type it excludes through).
  - A fact also names the roles with uncovered holders.
- **Investigate:** every administrator is covered, but for some only by a policy with an interval that this check does not know, for example a new option of Microsoft. A person has to read the setting in the portal and compare it with the limit.
  - A read that decides whether a user is covered fails (the users, the members of a group or the holders of a role), unless another user is proven not to be covered.
  - It is also Investigate when a policy includes or excludes the user's guest type only for specific external tenants, because the home tenant of a user is not on its user object: such a user never counts as covered.
  - Also when no emergency accounts are configured and every uncovered user holds a permanent Global Administrator assignment, because such a user may be an emergency account; the table lists them.
  - Also when the policies, the licenses or the role list could not be read, or the licenses are empty.
  - Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`.
- **Investigate:**
  - The role list is empty, or the active holders of a listed role could not be read; a fact names those roles.
- **Failed, one client app only:** When only a browser policy or only an apps policy covers the users, the fix adds a policy for the other client apps only if that policy already covers every user alone. Otherwise the fix is a new policy for all client apps, without a client-app condition.

**Needs:**

- Graph `identity/conditionalAccess/policies` and `subscribedSkus` (permission `Organization.Read.All`, to tell whether Entra ID P2 is present); the admin-roles config list; `roleManagement/directory/roleAssignmentScheduleInstances` (or `roleManagement/directory/roleAssignments` in a tenant without Entra ID P2 or Governance) filtered per listed role (permission `RoleManagement.Read.Directory`), once per role and run. `users` with id, userPrincipalName, displayName, userType, accountEnabled, onPremisesSyncEnabled, externalUserState and creationType (permission `User.Read.All`), read once per run and shared by the coverage checks. `groups/{id}/transitiveMembers` (permission `Group.Read.All`) for each group that a counting policy includes or excludes, once per group and run. `roleManagement/directory/roleAssignmentScheduleInstances` for each role that a counting policy includes or excludes, and for Directory Synchronization Accounts when a user is not covered, once per role and run.
- When a user is not covered, `users/{id}` for the emergency accounts in `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn` (optional), and `directoryObjects/{id}` and `roleManagement/directory/roleDefinitions` for the names in the table.
- Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Investigate.

**Not proven:**

- That the limit fits the organization: the check applies the Zero Trust Assessment limit.
- A point-in-time view of the users, group members and role assignments at run time.
- Eligible role assignments count only once activated, as Conditional Access sees them; administrative-unit scoped and custom roles are not supported by Conditional Access itself.
- Disabled accounts are not counted.
- User accounts of agents (`users/microsoft.graph.agentUser`) are not counted: policies for users do not apply to them.
- Administrators who hold only a role outside the list of 14 are not measured.
- Other session controls (app enforced restrictions, Defender for Cloud Apps) are listed but not judged.
- Only enabled policies count; a policy that is off or report-only applies no session control.
