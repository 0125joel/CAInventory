# Emergency-02: Break-glass is cloud-only

An emergency account should be cloud-only and not synced. That way an outage in your on-prem or hybrid chain does not drag your emergency access down with it.

**How to read the result**
- **Passed:** every configured emergency account is not synchronized, is enabled and has a permanent active Global Administrator assignment.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when a Graph read fails.
- **Failed:** at least one configured account is synchronized, disabled, or has no permanent active Global Administrator assignment. Microsoft asks for an active permanent assignment, and CIS 1.1.2 for accounts that are not disabled.

**Needs:** Graph (`users/{id}`, directory role definitions and role assignment schedule instances). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The table shows per account whether it is cloud-only, enabled and permanently assigned.

**Not proven:** only the configured accounts are assessed, and only for synchronization, enabled state and permanent Global Administrator assignment.
