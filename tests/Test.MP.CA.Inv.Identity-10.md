A user with an admin role is in a group excluded from CA. Sometimes deliberate, but it bypasses security policy for exactly the most sensitive accounts. Only emergency accounts and the directory synchronization account belong there.

**How to read the result**
- **Passed:** No active or eligible holder of any directory role is among the transitive members of groups excluded from enabled CA policies, other than the configured emergency accounts and holders of Directory Synchronization Accounts.
- **Failed:** Any other directory role holder is in an exclusion group.
- **Skipped:** No enabled policy excludes groups, or every excluded group no longer exists. Also when no emergency accounts are configured and only permanent Global Administrators are left, because one of those may be an emergency account. Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. Also when data cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies`, directory role definitions, active and eligible role schedule instances, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only successfully read transitive members are covered; groups that no longer exist are listed but not checked.

<!--- Results --->
%TestResult%
