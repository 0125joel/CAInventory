An emergency account should be cloud-only and not synced. That way an outage in your on-prem or hybrid chain does not drag your emergency access down with it.

**Review question:** Is this emergency account genuinely cloud-only and decoupled from on-prem?

**How to read the result**
- **Passed:** every configured emergency account is not synchronized, is enabled and has a permanent active Global Administrator assignment.
- **Investigate:** a configured account is disabled or lacks a permanent active Global Administrator assignment.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** at least one configured account is synchronized.

**Needs:** Graph (`users/{id}`, directory role definitions and role assignment schedule instances). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The result shows per account whether it is cloud-only, enabled and permanently assigned.

**Not proven:** only the configured accounts are assessed, and only for synchronization, enabled state and permanent Global Administrator assignment.

<!--- Results --->
%TestResult%
