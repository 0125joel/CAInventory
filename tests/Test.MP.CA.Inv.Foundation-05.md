A Conditional Access policy references a group that no longer exists or is soft-deleted. Such a dead reference makes the policy behave differently than intended: the target audience or the exclusion silently drops out.

**How to read the result**
- **Passed:** Every group ID in the include or exclude groups of any CA policy (all states) resolves to an existing group.
- **Skipped:** A group reference cannot be resolved authoritatively, for example a read error other than not found, and no other reference is proven to be gone.
- **Failed:** At least one referenced group is not in the group list and cannot be read directly; deleted-group state is recorded as evidence. When the recycle bin cannot be read, the result stays Failed, says so once, and shows 'Deleted; not known whether it can be restored'.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups`, `groups/{id}` and, for unresolved IDs, `directory/deletedItems/microsoft.graph.group` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Passed shows the references resolve; it does not assess the policies themselves.

## How to fix

The table names each policy, the group, and whether the group can still be restored.

- **Deleted less than 30 days ago and still needed:** In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Groups** > **Deleted groups**, select the group and restore it. The policy works again with the same group.
- **Gone for good, but the policy still needs these people:** create a new group with the right members and select it in the policy.
- **No longer needed:** remove the group from the policy.

Look at the include side first. If the deleted group was the only one the policy includes, the policy now protects nobody. If it was an exclusion, the people in it are no longer left out, which can block emergency or service accounts.

See [Restore a deleted group](https://learn.microsoft.com/en-us/entra/identity/users/groups-restore-deleted).

<!--- Results --->
%TestResult%
