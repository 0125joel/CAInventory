The account Entra Connect or Cloud Sync uses to synchronize carries the Directory Synchronization Accounts directory role. Microsoft names that account by role among the identities you exclude from blocking CA policies, and recommends selecting the role instead of the individual account. This check looks up the role holders deterministically, tests the exclusion, and removes them from the user-facing MFA-readiness checks where they would otherwise show up as false positives.

**Review question:** Should the sync account be excluded from these policies?

**How to read the result**
- **Passed:** Every Directory Synchronization Accounts role holder is excluded, directly or through the role, from every enabled policy that targets applications. Policy user scope and grant controls are not evaluated; policies that only target authentication contexts or user actions are skipped.
- **Investigate:** A holder lacks that exclusion but the policy has group exclusions, or data cannot be read. Skipped when no role holder exists.
- **Failed:** A holder lacks the exclusion and the policy has no group exclusions.

**Needs:** Graph directory role definitions, active and eligible role schedule instances, `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Group-based exclusions are not counted as Passed.

<!--- Results --->
%TestResult%
