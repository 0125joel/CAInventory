# Identity-10: No administrator in a CA exclusion group

An administrator in a group that is excluded from Conditional Access skips the policy. That affects exactly the most powerful accounts.

**What counts**
- Every active or eligible holder of a directory role.
- Only emergency accounts and the directory synchronization account belong in an excluded group.

**How to read the result**
- **Passed:** No active or eligible holder of any directory role is among the transitive members of groups excluded from enabled CA policies, other than the configured emergency accounts and holders of Directory Synchronization Accounts. A role held through a role-assignable group counts for the members of that group, also for the Directory Synchronization Accounts role. Service principals and agents are left out: policies for users do not apply to them (Microsoft Learn).
- **Failed:** Any other directory role holder is in an exclusion group. A person who holds a role through a role-assignable group is named, not the group. An excluded group that could not be read does not hide this; the result says how many groups could not be checked. The finding lists the policies that exclude each group. An administrator who falls under a policy of its own through the same group is Failed too; all policies that apply count together, so the steps leave such a group as it is and end the exclusion. They do that only when every member of the group is in the table: without the exclusion, the others would get the policies too. Nobody can meet a policy that blocks, so the steps never end an exclusion from such a policy. They name it, and say how to keep the exclusion apart.
- **Skipped:** No enabled policy excludes groups, or every excluded group no longer exists. Also when no emergency accounts are configured and only permanent Global Administrators are left, because one of those may be an emergency account. Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. Also when data cannot be read and no gap is proven.

**Needs:** Graph `identity/conditionalAccess/policies`, directory role definitions, active and eligible role schedule instances, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it). In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules.

**Not proven:** Only successfully read transitive members are covered; groups that no longer exist are listed but not checked. Names of members found through a role-assignable group are looked up for the first 50 only.
