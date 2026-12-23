Lists the registered method types per member user. Sensitive in nature: the per-user calls only run when the setting `CAInventory.IncludeSensitiveMethodDetails` is true, and only method types are kept (no phone numbers or other method data). Microsoft's own API overview advises against this per-user call for tenant-wide audit/reporting (it's meant for user-management scenarios); that's why userRegistrationDetails without the opt-in remains authoritative for readiness.

**How to read the result**
- **Skipped (Inventory, not a control):** Method types were listed for every member user (the table shows the first 20).
- **Skipped:** `CAInventory.IncludeSensitiveMethodDetails` is not true (default false), or no member users were returned. Also when the setting is not a boolean, or a user's methods could not be read.

**Needs:** Graph `users` and `users/{id}/authentication/methods`; settings `CAInventory.IncludeSensitiveMethodDetails`, optional `CAInventory.TenantId`.

**Not proven:** Only method types are listed; phone numbers and other method data are not included.

## How to fix

Nothing to fix: this check only lists, it does not judge.

It is off by default, because the list shows per person which methods they have. To use it, set `CAInventory.IncludeSensitiveMethodDetails` to true and treat the report as confidential. To judge methods you do not need this list: `MP.CA.Inv.Auth-12` and `MP.CA.Inv.Auth-13` do that without it.

<!--- Results --->
%TestResult%
