A user with an admin role is in a group excluded from CA. That lets exactly the most powerful accounts skip the policy. Only emergency accounts and the directory synchronization account belong there.

**How to read the result**
- **Passed:** No active or eligible holder of any directory role is among the transitive members of groups excluded from enabled CA policies, other than the configured emergency accounts and holders of Directory Synchronization Accounts. A role held through a role-assignable group counts for the members of that group, also for the Directory Synchronization Accounts role.
- **Failed:** Any other directory role holder is in an exclusion group. A person who holds a role through a role-assignable group is named, not the group. An excluded group that could not be read does not hide this; the result says how many groups could not be checked.
- **Skipped:** No enabled policy excludes groups, or every excluded group no longer exists. Also when no emergency accounts are configured and only permanent Global Administrators are left, because one of those may be an emergency account. Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. Also when data cannot be read and no gap is proven.

**Needs:** Graph `identity/conditionalAccess/policies`, directory role definitions, active and eligible role schedule instances, `groups/{id}/transitiveMembers` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it). In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules.

**Not proven:** Only successfully read transitive members are covered; groups that no longer exist are listed but not checked. Names of members found through a role-assignable group are looked up for the first 50 only.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Groups** > **All groups** and open the group in the table.
2. Remove the administrator from the group, also when the membership comes through a nested group.
3. Check first that this person can meet the policy, for example with a passkey or a managed device.

If the person needs the exclusion for normal work, give them a separate account for administration that is not in the group.

If the result says that no emergency accounts are configured, set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so the check knows which accounts may be left out.

<!--- Results --->
%TestResult%
