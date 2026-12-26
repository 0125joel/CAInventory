# Identity-08: CA groups are protected against self-addition

Checks that every group a policy that is on includes or excludes is protected.

**What counts**
- A role-assignable group. The Privileged Role Administrator and the owners of the group can change its members by default.
- A group in a restricted management administrative unit that is not public. Only the administrators of that unit can change its members.
- An ordinary group does not count, because every group owner and group administrator can change who the policy applies to.

This is a rule of this pack. Maester asks the same (`Test-MtCaGroupsRestricted`). Microsoft does not ask for it. Learn allows any type of group in a policy and advises an ordinary security group for the exclusion of emergency accounts.

**How to read the result**
- **Passed:** Every existing group referenced by an enabled CA policy, and every group nested in one of them, is role-assignable, or in a restricted management administrative unit and not public.
- **Failed:** A referenced group, or a group nested in one, is neither, so an ordinary group owner or group administrator can change who the policy applies to. A public group in a restricted unit fails as well, because users can still join it themselves; the finding and the table say so. The finding lists the policies that use each open group, and for a nested group the policies that use its parent, shown as `Name (in Parent)`.
- **Skipped:** No enabled policy references groups, or none of the referenced groups exist (they were all deleted). Also when the members of a used group cannot be read and no gap is proven. Also when data cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}` and `groups/{id}/transitiveMembers` for the used groups that are not role-assignable (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Only these two protections are checked, not every possible membership-management path. PIM for Groups is not read: it needs a permission this pack does not ask for.
