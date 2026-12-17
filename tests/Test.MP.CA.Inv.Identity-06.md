A group that excludes users in CA but has no owner. Without an owner, nobody is accountable for who ends up in the exclusion. This is considered the biggest hidden risk in CA standardization, and rightly so.

**How to read the result**
- **Passed:** Every existing group excluded from an enabled CA policy has at least one owner.
- **Failed:** An existing excluded group has no owner.
- **Skipped:** None of the excluded groups still exist (the table lists their names while the recycle bin still has them). Deleted references are reported by MP.CA.Inv.Foundation-05. Skipped when no group is excluded. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}`, `groups/{id}/owners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Groups that no longer exist are not checked.

<!--- Results --->
%TestResult%
