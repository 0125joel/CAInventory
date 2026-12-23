An emergency account should be cloud-only and not synced. That way an outage in your on-prem or hybrid chain does not drag your emergency access down with it.

**How to read the result**
- **Passed:** every configured emergency account is not synchronized, is enabled and has a permanent active Global Administrator assignment.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when a Graph read fails.
- **Failed:** at least one configured account is synchronized, disabled, or has no permanent active Global Administrator assignment. Microsoft asks for an active permanent assignment, and CIS 1.1.2 for accounts that are not disabled.

**Needs:** Graph (`users/{id}`, directory role definitions and role assignment schedule instances). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The result shows per account whether it is cloud-only, enabled and permanently assigned.

**Not proven:** only the configured accounts are assessed, and only for synchronization, enabled state and permanent Global Administrator assignment.

## How to fix

The table shows per account what is missing.

- **Synchronized from on-premises:** create a new cloud-only account on your .onmicrosoft.com domain, set it up as an emergency account, and take the synchronized one out of that role.
- **Disabled:** enable the account and test that it can sign in.
- **No permanent Global Administrator:** go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments** and give an active assignment without an end date.

**No emergency accounts configured:** set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. The pack never guesses which accounts these are.

See [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

<!--- Results --->
%TestResult%
