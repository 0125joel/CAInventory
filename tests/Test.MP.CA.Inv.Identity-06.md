Checks that every group excluded from an enabled policy has at least two owners. Everyone in such a group skips the policy. Without an owner nobody watches who is in it, and with one owner that stops when the person leaves. Microsoft advises at least two owners.

**How to read the result**
- **Passed:** Every existing group excluded from an enabled CA policy has at least two owners, and Graph returns the owners of every one of them.
- **Failed:** An existing excluded group has fewer than two owners (zero or one). Groups whose owners Graph does not return are listed in the table and never count as a gap.
- **Skipped:** Graph returns the owners of none of the existing excluded groups (reason: Owners not available in Graph). Also when Graph does not return the owners of some excluded groups and no group that it does return has fewer than two owners (reason: Owners not available in Graph). Also when none of the excluded groups still exist (the table lists their names while the recycle bin still has them). Deleted references are reported by MP.CA.Inv.Foundation-05. Skipped when no group is excluded. Also when data cannot be read, and no other group has a proven gap.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}` with `onPremisesSyncEnabled`, `mailEnabled` and `groupTypes`, `groups/{id}/owners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Groups that no longer exist are not checked. Groups synced from on-premises and groups managed in Exchange are not checked, because Graph does not return their owners (Learn, List group owners).

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Groups** > **All groups** and open the group in the table.
2. Select **Owners** > **Add owners** and add people until there are at least two. Choose people who can decide who may skip the policy.
3. Let them check the current members and remove whoever no longer belongs there.

**Owners not available in Graph:** for a group that comes from on-premises Active Directory or Exchange, write down elsewhere who is responsible, or use a cloud security group for the exclusion.

**An owner can add members, and so let people skip the policy.** `MP.CA.Inv.Identity-08` checks how the group is protected.

See [Manage groups and group membership](https://learn.microsoft.com/en-us/entra/fundamentals/how-to-manage-groups).

<!--- Results --->
%TestResult%
