A user with an admin role is in a group excluded from CA. Sometimes deliberate, but it bypasses security policy for exactly the most sensitive accounts. Check whether that is really intended.

**Review question:** Is it deliberate that this admin falls outside the policy?

**How to read the result**
- **Passed:** No active or eligible holder of any directory role is among the transitive members of groups excluded from enabled CA policies.
- **Investigate:** A directory role holder is in an exclusion group.
- **Skipped:** No enabled policy excludes groups, or every excluded group no longer exists. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies`, directory role definitions, active and eligible role schedule instances, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only successfully read transitive members are covered; groups that no longer exist are listed but not checked.

<!--- Results --->
%TestResult%
