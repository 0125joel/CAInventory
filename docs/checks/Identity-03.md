# Identity-03: Every member in an 'All users' policy can do MFA

Cross-checks the users within an enabled 'All users' CA policy (minus explicit exclusions) against isMfaCapable from userRegistrationDetails. A user who is not MFA-capable gets stuck once the policy is enforced. The source has some reporting latency, so a member who registered today can still be listed.

**How to read the result**
- **Passed:** Every enabled member in enabled all-users CA scope, excluding sync identities and confirmed exclusions, is MFA-capable.
- **Failed:** A member is not MFA-capable. CIS Microsoft 365 Foundations Benchmark 5.2.3.4 counts every member, so dormant accounts count too; the table lists the ones that signed in last first, over a 90-day window. The result also says how many of them signed in during the last 90 days, and how many members have no registration data. A group or role exclusion that could not be read does not hide a member who is proven not to be MFA-capable; the result says how many members could not be checked.
- **Skipped:** No enabled all-users policy exists. Also when registration data is missing for a member and nobody is proven not to be MFA-capable, or when data cannot be read and no member is proven.

**Authentication context:** a policy for only an authentication context does not count, also when it is for all users. It applies when an app or action asks for that context, not at a normal sign-in. A policy with None as target resource applies nowhere and does not count either.

**Needs:** Graph `identity/conditionalAccess/policies`, `users`, directory role definitions, active and eligible role schedule instances, `reports/authenticationMethods/userRegistrationDetails`, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it). In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules. User accounts of agents (`users/microsoft.graph.agentUser`) are left out: a policy for all users does not apply to them.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** Registration capability is not enforcement assurance. Sync identities and confirmed direct, group or role exclusions are left out of the check.
