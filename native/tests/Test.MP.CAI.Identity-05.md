The account Entra Connect or Cloud Sync uses to synchronize carries the Directory Synchronization Accounts directory role. Microsoft names that account by role among the identities you exclude from blocking CA policies, and recommends selecting the role instead of the individual account. This check looks up the role holders deterministically, tests the exclusion, and removes them from the user-facing MFA-readiness checks where they would otherwise show up as false positives.

**Review question:** Should the sync account be excluded from these policies?

<!--- Results --->
%TestResult%
