Cross-checks accounts whose name looks like a service or shared account against the scope of an enabled 'All users' CA policy. A non-interactive account within scope can get stuck on MFA. The name is only a guess, so always confirm; the same name matching as Identity-02.

**Review question:** Should this service account fall within the user scope?

To accept an account, add `MP.CA.Inv.Identity-04|user@domain=yyyy-MM-dd` to `CAInventory.AcceptedFindings` (the account's user principal name or object id, with the date of your decision). An entry is valid for 365 days.

**How to read the result**
- **Passed:** No account whose name looks like a service or shared account remains in enabled all-users scope after exclusions (users, groups and roles) and sync-account removal, or you accepted each of the accounts that remain.
- **Investigate:** Accounts with such a name remain in scope and you did not accept them (the table shows their last sign-in over a 90-day window, and an Accepted column when you accepted some).
- **Skipped:** No enabled all-users policy exists. Also when data cannot be read, for example a group or role exclusion, and no account is proven to be in scope.

**Needs:** Graph `identity/conditionalAccess/policies`, `users`, directory role definitions, active and eligible role schedule instances, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is not a complete service-account inventory.

<!--- Results --->
%TestResult%
