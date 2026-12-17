The account Entra Connect or Cloud Sync uses to synchronize carries the Directory Synchronization Accounts directory role. Microsoft's Conditional Access templates exclude the Directory Synchronization Accounts role, so the account is excluded by role rather than by name. This check looks up the role holders deterministically, tests the exclusion, and removes them from the user-facing MFA-readiness checks where they would otherwise show up as false positives.

**How to read the result**
- **Passed:** No enabled policy that targets applications reaches a Directory Synchronization Accounts role holder: the holder is excluded directly, through the role or through a group, or is not included. A policy includes the holder through all users, the account itself, one of its roles or a group. Grant controls are not evaluated; policies that only target authentication contexts or user actions are skipped.
- **Skipped:** No role holder exists. Also when data cannot be read.
- **Failed:** A holder is included in such a policy and not excluded from it.

**Needs:** Graph directory role definitions, active and eligible role schedule instances, `identity/conditionalAccess/policies` (Read-CAInvGraph), `groups/{id}/transitiveMembers` for included and excluded groups. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Grant controls are not evaluated.

<!--- Results --->
%TestResult%
