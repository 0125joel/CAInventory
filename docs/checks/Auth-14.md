# Auth-14: Individual authentication methods

Lists the registered method types per member user. Sensitive in nature: the per-user calls only run when the setting `CAInventory.IncludeSensitiveMethodDetails` is true, and only method types are kept (no phone numbers or other method data). Microsoft's own API overview advises against this per-user call for tenant-wide audit/reporting (it's meant for user-management scenarios); that's why userRegistrationDetails without the opt-in remains authoritative for readiness.

**How to read the result**
- **Skipped (Inventory, not a control):** Method types were listed for every member user (the table shows the first 20).
- **Skipped:** `CAInventory.IncludeSensitiveMethodDetails` is not true (default false), or no member users were returned. Also when the setting is not a boolean, or a user's methods could not be read.

**Needs:** Graph `users` and `users/{id}/authentication/methods`. Permissions `User.Read.All` and `UserAuthenticationMethod.Read.All`. Settings `CAInventory.IncludeSensitiveMethodDetails`, optional `CAInventory.TenantId`.

**Not proven:** Only method types are listed; phone numbers and other method data are not included.
