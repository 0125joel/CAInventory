Cross-checks accounts whose name looks like a service or shared account against the scope of an enabled 'All users' CA policy. A non-interactive account within scope can get stuck on MFA. The name is only a guess, so always confirm; the same name matching as Identity-02.

**Review question:** Should this service account fall within the user scope?

**How to read the result**
- **Passed:** No account whose name looks like a service or shared account remains in enabled all-users scope after exclusions and sync-account removal.
- **Investigate:** Accounts with such a name remain in scope (the table shows their last sign-in over a 90-day window; unresolved role exclusions are noted).
- **Skipped:** No enabled all-users policy exists. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies`, `users`, directory role definitions, active and eligible role schedule instances, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is not a complete service-account inventory.

<!--- Results --->
%TestResult%
