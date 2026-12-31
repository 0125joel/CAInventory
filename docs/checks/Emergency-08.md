# Emergency-08: Emergency access without dependency on PIM

Checks whether there is a way in that does not depend on a PIM activation. Microsoft says emergency accounts get Global Administrator permanently active, not eligible.

Microsoft names this lockout scenario: all Global Administrator and Privileged Role Administrator assignments are eligible, activation requires approval, and no approvers are selected.

Emergency-02 judges the state of each configured account. This check judges the permanent assignment. Without a configured account it is Investigate, but it names the users with a permanent assignment.

**How to read the result**
- **Passed:** every configured emergency account has a permanent active Global Administrator assignment.
- **Investigate:** no emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn), a Graph read fails, or an assignment has no principal type. Also when an account holds the role only through a group in a tenant with PIM, because that membership can be temporary, or when such a group cannot be read and may hold an account.
- **Failed:** at least one configured account has no permanent active Global Administrator assignment. When no user has one at all, the conclusion says so. The table shows which account has none. A role held through a group counts in a tenant without PIM. Without Entra ID P2 or Governance the steps point to **Roles & admins**, not to PIM.

**Needs:** Graph (directory role definitions and role assignment schedule instances; `groups/{id}/transitiveMembers` for a group that holds the role; `users/{id}` for configured accounts). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`. In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules.

The table shows per configured account whether it has a permanent assignment.

**Not proven:** that the emergency accounts can actually sign in (credentials, Conditional Access exclusions, methods); other Emergency checks cover parts of that. The check does not look at Privileged Role Administrator or other roles. The check cannot read PIM for Groups. Microsoft Learn asks for a permanent Global Administrator assignment and does not name the route through a group, neither as allowed nor as forbidden; counting it is how this pack reads it.
