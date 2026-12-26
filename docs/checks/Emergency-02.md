# Emergency-02: Break-glass is cloud-only

An emergency account should be cloud-only and not synced. That way an outage in your on-prem or hybrid chain does not drag your emergency access down with it. An external account (`#EXT#` in the user principal name) is not cloud-only here either: it signs in with another tenant or a personal account.

**How to read the result**
- **Passed:** every configured emergency account belongs to this tenant, is not synchronized, is enabled and has a permanent active Global Administrator assignment.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when an account or the roles cannot be read and no gap is proven.
- **Failed:** at least one configured account is synchronized, is an external account, is disabled, or has no permanent active Global Administrator assignment. Microsoft asks for an active permanent assignment, and CIS 1.1.2 for accounts that are not disabled. Roles that cannot be read do not hide the first three; the finding then says what was not checked.

A role held through a group counts in a tenant without PIM. With PIM the result is **Investigate**, because the membership can be temporary and the check cannot read PIM for Groups. Microsoft Learn asks for a permanent Global Administrator assignment and does not name the route through a group, neither as allowed nor as forbidden; counting it is how this pack reads it. **Skipped** when such a group cannot be read and may hold an account.

**Needs:** Graph (`users/{id}`, directory role definitions and role assignment schedule instances, `groups/{id}/transitiveMembers` for a group that holds the role). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The table shows per account whether it is cloud-only, enabled and permanently assigned.

**Not proven:** only the configured accounts are assessed, and only for synchronization, enabled state and permanent Global Administrator assignment.
