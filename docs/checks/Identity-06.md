# Identity-06: Every CA exclusion group has at least two owners

Checks that every group excluded from an enabled policy has at least two owners. Everyone in such a group skips the policy. Without an owner nobody watches who is in it, and with one owner that stops when the person leaves. Microsoft advises at least two owners.

**How to read the result**
- **Passed:** Every existing group excluded from an enabled CA policy has at least two owners, and Graph returns the owners of every one of them.
- **Failed:** An existing excluded group has fewer than two owners (zero or one). Groups whose owners Graph does not return are listed in the table and never count as a gap.
- **Skipped:** Graph returns the owners of none of the existing excluded groups (reason: Owners not available in Graph).
  - Also when Graph does not return the owners of some excluded groups and no group that it does return has fewer than two owners (reason: Owners not available in Graph).
  - Also when none of the excluded groups still exist (the table lists their names while the recycle bin still has them).
  - Deleted references are reported by MP.CA.Inv.Foundation-05.
  - Skipped when no group is excluded.
  - Also when data cannot be read, and no other group has a proven gap.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}` with `onPremisesSyncEnabled`, `mailEnabled` and `groupTypes`, `groups/{id}/owners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Whether an owner can change the members: in a restricted management administrative unit only the administrators of that unit can (Microsoft Learn). `MP.CA.Inv.Identity-08` reads that. Groups that no longer exist are not checked. Groups synced from on-premises and groups managed in Exchange are not checked, because Graph does not return their owners (Learn, List group owners).
