Cross-checks accounts whose name looks like a service or shared account against the scope of an enabled 'All users' CA policy. A non-interactive account within scope can get stuck on MFA. The name is only a guess, so always confirm; the same name matching as Identity-02.

**Review question:** Should this service account fall within the user scope?

To accept an account, add `MP.CA.Inv.Identity-04|user@domain=yyyy-MM-dd` to `CAInventory.AcceptedFindings` (the account's user principal name or object id, with the date of your decision). An entry is valid for 365 days.

**How to read the result**
- **Passed:** No account whose name looks like a service or shared account remains in enabled all-users scope after exclusions (users, groups and roles) and sync-account removal, or you accepted each of the accounts that remain, or none remains and a person confirmed in `CAInventory.ManualConfirmations` that no such account is in scope.
- **Investigate:** Accounts with such a name remain in scope and you did not accept them (the table shows their last sign-in over a 90-day window, and an Accepted column when you accepted some). Also when none remains but nobody has confirmed that none is in scope: a name does not prove it. Add `MP.CA.Inv.Identity-04=yyyy-MM-dd` to `CAInventory.ManualConfirmations` to record the confirmation; it is valid for 365 days.
- **Skipped:** No enabled all-users policy exists. Also when data cannot be read, for example a group or role exclusion, and no account is proven to be in scope.

**Needs:** Graph `identity/conditionalAccess/policies`, `users`, directory role definitions, active and eligible role schedule instances, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Settings `CAInventory.AcceptedFindings` and `CAInventory.ManualConfirmations` (`MP.CA.Inv.Identity-04=yyyy-MM-dd`). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it). In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules. User accounts of agents (`users/microsoft.graph.agentUser`) are left out: a policy for all users does not apply to them.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** This is not a complete service-account inventory.

## How to fix

Decide for each account in the table whether the policy for all users fits it.

- **A person signs in with it:** keep it in the policy and make sure it can do MFA, then accept it.
- **A script or application uses it:** replace it with a managed identity or a service principal. Until then, exclude it and give it its own policy, for example one that blocks it outside a trusted location.
- **Nobody uses it:** disable it.

**You checked an item and it is as intended:** record it in `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Identity-04|<user id or user principal name>=yyyy-MM-dd`. It is valid for 365 days.

**No account was found:** if you are sure that none is in scope, record that with `MP.CA.Inv.Identity-04=yyyy-MM-dd` in `CAInventory.ManualConfirmations`.

<!--- Results --->
%TestResult%
