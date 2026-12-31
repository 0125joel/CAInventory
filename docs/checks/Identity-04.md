# Identity-04: Possible service accounts in 'All users' policies reviewed

Cross-checks accounts whose name looks like a service or shared account against the scope of an enabled 'All users' CA policy. A non-interactive account within scope can get stuck on MFA. The name is only a guess, so always confirm; the same name matching as Identity-02.

**Review question:** Should this service account fall within the user scope?

To accept an account, add `MP.CA.Inv.Identity-04|user@domain=yyyy-MM-dd` to `CAInventory.AcceptedFindings` (the account's user principal name or object id, with the date of your decision). An entry is valid for 365 days.

**How to read the result**
- **Passed:** No account whose name looks like a service or shared account remains in enabled all-users scope after exclusions (users, groups, roles and guest types) and sync-account removal, or you accepted each of the accounts that remain, or none remains and a person confirmed in `CAInventory.ManualConfirmations` that no such account is in scope.
- **Investigate:** Accounts with such a name remain in scope and you did not accept them (the table shows their last sign-in over a 90-day window, and an Accepted column when you accepted some). An external member under a policy that excludes external members of specific organizations is listed as maybe not in scope, because its organization is not on the user object. Also when none remains but nobody has confirmed that none is in scope: a name does not prove it. Add `MP.CA.Inv.Identity-04=yyyy-MM-dd` to `CAInventory.ManualConfirmations` to record the confirmation; it is valid for 365 days.
- **Skipped:** No enabled all-users policy exists. Also when data cannot be read, for example a group or role exclusion, and no account is proven to be in scope.

**Authentication context:** a policy for only an authentication context does not count, also when it is for all users. It applies when an app or action asks for that context, not at a normal sign-in. A policy with None as target resource applies nowhere and does not count either.

**Needs:** Graph `identity/conditionalAccess/policies`, `users`, directory role definitions, active and eligible role schedule instances, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Settings `CAInventory.AcceptedFindings` and `CAInventory.ManualConfirmations` (`MP.CA.Inv.Identity-04=yyyy-MM-dd`). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it). In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules. User accounts of agents (`users/microsoft.graph.agentUser`) are left out: a policy for all users does not apply to them.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Without sign-in data:** when Graph refuses `signInActivity` (a tenant without Microsoft Entra ID P1), the users are still read. The activity column then says Not read; the result does not change.

**Not proven:** This is not a complete service-account inventory. The check recognizes a name that holds svc or sa- at the start of a word, or equip, equipment, service, shared, room, test, automation, noreply or no-reply as a word of its own. The domain of a name does not count, and the user account of an agent is left out. An underscore, a digit, a dot or a hyphen separates words, so svc_backup, svcsql and test1 count, and testuser does not.
