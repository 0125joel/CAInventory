A group that excludes users in CA but has no owner. Without an owner, nobody is accountable for who ends up in the exclusion. This is considered the biggest hidden risk in CA standardization, and rightly so.

**How to read the result**
- **Passed:** Every existing group excluded from an enabled CA policy has at least one owner.
- **Investigate:** None of the excluded groups still exist, or data cannot be read. Skipped when no group is excluded.
- **Failed:** An existing excluded group has no owner.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}`, `groups/{id}/owners` (Read-CaiGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Groups that no longer exist are not checked.

<!--- Results --->
%TestResult%
