The account Entra Connect or Cloud Sync uses to synchronize carries the Directory Synchronization Accounts directory role. Microsoft's Conditional Access templates exclude the Directory Synchronization Accounts role, so the account is excluded by role rather than by name. This check looks up the role holders deterministically, tests the exclusion, and removes them from the user-facing MFA-readiness checks where they would otherwise show up as false positives.

**Review question:** Should the sync account be excluded from these policies?

**How to read the result**
- **Passed:** No enabled policy that targets applications reaches a Directory Synchronization Accounts role holder: the holder is excluded directly or through the role, or is not included. A policy includes the holder through all users, the account itself, one of its roles or a group. Grant controls are not evaluated; policies that only target authentication contexts or user actions are skipped.
- **Investigate:** A holder lacks that exclusion but the policy has group exclusions.
- **Skipped:** No role holder exists. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** A holder lacks the exclusion and the policy has no group exclusions.

**Needs:** Graph directory role definitions, active and eligible role schedule instances, `identity/conditionalAccess/policies` (Read-CAInvGraph), `groups/{id}/transitiveMembers` for included groups. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Group-based exclusions are not counted as Passed. Grant controls are not evaluated.

<!--- Results --->
%TestResult%
