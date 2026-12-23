Checks whether there is still a way in that does not depend on a PIM activation. Microsoft prescribes that emergency accounts get the Global Administrator role permanently active and not eligible, and itself names the opposite situation as a lockout scenario: all Global Administrator and Privileged Role Administrator assignments are eligible, activation requires approval, and no approvers are selected. If there is not a single permanent Global Admin, or the permanent roles sit with day-to-day admins but not with a confirmed emergency account, the check fails. Emergency-02 does not report this: it judges per configured emergency account and is skipped when none is configured, while that is exactly when the question is most urgent. Without configured accounts this check is also skipped, but it then names the users who hold a permanent Global Administrator assignment.

**How to read the result**
- **Passed:** every configured emergency account has a permanent active Global Administrator assignment.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when a Graph read fails. Also when an assignment has no principal type.
- **Failed:** no user has a permanent active Global Administrator assignment, or at least one configured account has none. The finding names the accounts without one.

**Needs:** Graph (directory role definitions and role assignment schedule instances; `users/{id}` for configured accounts). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`. In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules.

The result shows per configured account whether it has a permanent assignment.

**Not proven:** that the emergency accounts can actually sign in (credentials, Conditional Access exclusions, methods); other Emergency checks cover parts of that. The check does not look at Privileged Role Administrator or other roles.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments** and select Global Administrator.
2. Give each emergency account in the result an **Active** assignment that is **Permanently assigned**.
3. Remove the eligible assignment of that account.

**Nobody has a permanent assignment:** first set up two emergency accounts (`MP.CA.Inv.Emergency-01`), and give them this assignment.

Does the role setting not allow a permanent active assignment? Change that first under **Settings** of the role.

**No emergency accounts configured:** set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. The pack never guesses which accounts these are.

See [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

<!--- Results --->
%TestResult%
