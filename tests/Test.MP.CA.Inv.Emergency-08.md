Checks whether there is still a way in that does not depend on a PIM activation. Microsoft prescribes that emergency accounts get the Global Administrator role permanently active and not eligible, and itself names the opposite situation as a lockout scenario: all Global Administrator and Privileged Role Administrator assignments are eligible, activation requires approval, and no approvers are selected. If there is not a single permanent Global Admin, or the permanent roles sit with day-to-day admins but not with a confirmed emergency account, that is a Gap. Emergency-02 does not report this: it judges per configured emergency account and is skipped when none is configured, while that is exactly when the question is most urgent. Without configured accounts this check is also skipped, but it then names the users who hold a permanent Global Administrator assignment.

**How to read the result**
- **Passed:** at least one configured emergency account has a permanent active Global Administrator assignment.
- **Investigate:** some Global Administrator assignments have no principal type; a Graph read fails.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn).
- **Failed:** no user has a permanent active Global Administrator assignment, or none of the configured accounts has one.

**Needs:** Graph (directory role definitions and role assignment schedule instances; `users/{id}` for configured accounts). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The result shows per configured account whether it has a permanent assignment.

**Not proven:** the test requires at least one match, so Passed does not show that every configured account has a permanent assignment.

<!--- Results --->
%TestResult%
