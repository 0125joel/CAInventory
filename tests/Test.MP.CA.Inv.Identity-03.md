Cross-checks the users within an enabled 'All users' CA policy (minus explicit exclusions) against isMfaCapable from userRegistrationDetails. A user who is not MFA-capable gets stuck once the policy is enforced. The source has some reporting latency, so a member who registered today can still be listed.

**How to read the result**
- **Passed:** Every enabled member in enabled all-users CA scope, excluding sync identities and confirmed exclusions, is MFA-capable.
- **Failed:** A member is not MFA-capable. CIS Microsoft 365 Foundations Benchmark 5.2.3.4 counts every member, so dormant accounts count too; the table lists the ones that signed in last first, over a 90-day window. The result also says how many of them signed in during the last 90 days, and names members without registration data. A group or role exclusion that could not be read does not hide a member who is proven not to be MFA-capable; the result says how many members could not be checked.
- **Skipped:** No enabled all-users policy exists. Also when registration data is missing for a member and nobody is proven not to be MFA-capable, or when data cannot be read and no member is proven.

**Needs:** Graph `identity/conditionalAccess/policies`, `users`, directory role definitions, active and eligible role schedule instances, `reports/authenticationMethods/userRegistrationDetails`, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it). In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules. User accounts of agents (`users/microsoft.graph.agentUser`) are left out: a policy for all users does not apply to them.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** Registration capability is not enforcement assurance. Sync identities and confirmed direct, group or role exclusions are left out of the check.

## How to fix

The table lists the members who signed in last first. Start there.

- **The account is used:** ask the person to register a method at [aka.ms/mysecurityinfo](https://aka.ms/mysecurityinfo). Someone without any method can start with a Temporary Access Pass (`MP.CA.Inv.Auth-03`). A registration campaign helps for larger groups.
- **The account is no longer used:** disable it. The check counts only enabled members.
- **It is a service account:** see `MP.CA.Inv.Identity-04`.

The report that this check reads runs behind, so someone who registered today can still be listed.

See [Combined security information registration](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-registration-mfa-sspr-combined).

<!--- Results --->
%TestResult%
