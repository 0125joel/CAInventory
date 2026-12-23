Microsoft creates Conditional Access policies in the tenant itself, in report-only, and turns them on by itself no less than 30 days later unless you set them to Off. They cannot be renamed or deleted; you can only adjust the state and the exclusions. This check inventories them and tests whether the emergency accounts are excluded, so a policy that you did not turn on yourself cannot lock them out. Note that Graph has no field that marks a managed policy; recognition relies on the name prefix Microsoft documents.

**How to read the result**
- **Passed:** No policy's name starts with the Microsoft-managed name prefix, or every enabled restricting match that includes a configured emergency account excludes it, directly, through a group or through a role. A Microsoft-managed policy in report-only that does not exclude the account does not fail the check, because report-only policies do not block access and do not need an exclusion; the result names them, because Microsoft can switch them on, and lists them in the table.
- **Skipped:** No emergency accounts are configured while a match restricts sign-in. Set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. Also when no restricting match includes a configured emergency account (it targets other users or groups, guests, or agent or workload identities), or when data cannot be read and no gap is proven.
- **Failed:** A configured emergency account is not excluded from an enabled restricting match that includes it. A group or role that could not be read does not hide this; the result says how many policy checks could not be made. Report-only Microsoft-managed gaps are added to the table and named in the text, with the advice to exclude the account before Microsoft switches the policy on.

**Needs:** Graph `identity/conditionalAccess/policies`, `groups/{id}/transitiveMembers`, `users/{id}` (Read-CAInvGraph). Settings `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn`, `CAInventory.TenantId`.

**Custom roles:** Conditional Access supports only built-in directory roles (Microsoft Learn), so a custom role in a policy includes and excludes nobody. The same goes for a role that no longer exists. The role definitions (Graph `roleManagement/directory/roleDefinitions`, permission `RoleManagement.Read.Directory`) are read only when a policy uses a role other than the 14 administrator roles and Directory Synchronization Accounts. When a definition that decides the result cannot be read, the check is Skipped.

**Not proven:** A policy of your own whose name starts with Microsoft-managed: is counted too; Graph has no property that proves who created a policy. A match counts as including an emergency account through all users, the account itself, a group it is a transitive member of, or any built-in directory role; role membership is not resolved, so a role include counts on the safe side. A match without a user include (agent identities, agent users, guests only, workload identities) is not checked for exclusions.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Policies** and open the Microsoft-managed policy in the table.
2. Select **Edit**. You can change only the state and the exclusions.
3. Exclude your emergency accounts, directly or through a group.
4. Do this for the policies in Report-only too. Microsoft can switch those on, as a rule no less than 30 days after they appear in your tenant.

If you have your own policy that asks the same, you can set the Microsoft-managed one to **Off**. It then stays off.

If the result says that no emergency accounts are configured, set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`, so the check knows which accounts may be left out.

See [Microsoft-managed policies](https://learn.microsoft.com/en-us/entra/identity/conditional-access/managed-policies).

<!--- Results --->
%TestResult%
