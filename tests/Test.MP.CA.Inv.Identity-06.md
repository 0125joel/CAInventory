A group that excludes users in CA but has no owner. Without an owner, nobody is accountable for who ends up in the exclusion. This is considered the biggest hidden risk in CA standardization, and rightly so.

**How to read the result**
- **Passed:** Every existing group excluded from an enabled CA policy has at least two owners, and Graph returns the owners of every one of them.
- **Failed:** An existing excluded group has fewer than two owners (zero or one). Groups whose owners Graph does not return are listed in the table and never count as a gap.
- **Skipped:** Graph returns the owners of none of the existing excluded groups (reason: Owners not available in Graph). Also when Graph does not return the owners of some excluded groups and no group that it does return has fewer than two owners (reason: Owners not available in Graph). Also when none of the excluded groups still exist (the table lists their names while the recycle bin still has them). Deleted references are reported by MP.CA.Inv.Foundation-05. Skipped when no group is excluded. Also when data cannot be read, and no other group has a proven gap.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}` with `onPremisesSyncEnabled`, `mailEnabled` and `groupTypes`, `groups/{id}/owners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Groups that no longer exist are not checked. Groups synced from on-premises and groups managed in Exchange are not checked, because Graph does not return their owners (Learn, List group owners).

<!--- Results --->
%TestResult%
