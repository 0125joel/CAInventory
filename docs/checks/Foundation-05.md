# Foundation-05: Every group used in a CA policy exists

A Conditional Access policy references a group that no longer exists or is soft-deleted. Such a dead reference makes the policy behave differently than intended: the target audience or the exclusion silently drops out.

**How to read the result**
- **Passed:** Every group ID in the include or exclude groups of any CA policy (all states) resolves to an existing group. Also when no policy includes or excludes a group: there is no group to look for, and everything was read.
- **Investigate:** A group reference cannot be resolved authoritatively, for example a read error other than not found, and no other reference is proven to be gone.
- **Failed:** At least one referenced group is not in the group list and cannot be read directly; deleted-group state is recorded as evidence. When the recycle bin cannot be read, the result stays Failed, says so once, and shows 'Deleted; not known whether it can be restored'.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups`, `groups/{id}` and, for unresolved IDs, `directory/deletedItems/microsoft.graph.group` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Passed shows the references resolve; it does not assess the policies themselves.
