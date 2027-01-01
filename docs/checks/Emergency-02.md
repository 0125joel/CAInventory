# Emergency-02: Break-glass is cloud-only

An emergency account should be cloud-only and not synced. That way an outage in your on-prem or hybrid chain does not drag your emergency access down with it. An external account (`#EXT#` in the user principal name) is not cloud-only here either: it signs in with another tenant or a personal account.

**How to read the result**
- **Passed:** every configured emergency account belongs to this tenant, is not synchronized and is enabled.
- **Investigate:** no emergency account is configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn), or the accounts cannot be read and no gap is proven.
- **Failed:** at least one configured account is synchronized, is an external account, or is disabled. Microsoft asks for cloud-only accounts, and CIS 1.1.2 for accounts that are not disabled. An account that cannot be read does not hide the others; the finding then says what was not checked.

The permanent Global Administrator assignment of each account is judged by `MP.CA.Inv.Emergency-08`, not here.

**Needs:** Graph (`users/{id}`). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The table shows per account whether it is cloud-only and enabled.

**Not proven:** only the configured accounts are assessed, and only for synchronization and enabled state. Whether an account holds Global Administrator permanently is `MP.CA.Inv.Emergency-08`.
