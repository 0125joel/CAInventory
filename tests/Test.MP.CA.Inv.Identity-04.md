Cross-checks heuristically recognized service/shared accounts against the scope of an enabled 'All users' CA policy. A non-interactive account within scope can get stuck on MFA. Name heuristic, so always confirm; the same pattern recognition as Identity-02.

**Review question:** Should this service account fall within the user scope?

**How to read the result**
- **Passed:** No name-heuristic service or shared account remains in enabled all-users scope after exclusions and sync-account removal.
- **Investigate:** Candidates remain (unresolved role exclusions are noted), or data cannot be read. Skipped when no enabled all-users policy exists.

**Needs:** Graph `identity/conditionalAccess/policies`, `users`, directory role definitions, active and eligible role schedule instances, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is not a complete service-account inventory.

<!--- Results --->
%TestResult%
