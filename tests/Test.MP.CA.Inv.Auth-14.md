Lists the registered method types per member user. Sensitive in nature: the per-user calls only run when the setting `CAInventory.IncludeSensitiveMethodDetails` is true, and only method types are kept (no phone numbers or other method data). Microsoft's own API overview advises against this per-user call for tenant-wide audit/reporting (it's meant for user-management scenarios); that's why userRegistrationDetails without the opt-in remains authoritative for readiness.

**How to read the result**
- **Passed:** Method types were listed for every member user (the table shows the first 20).
- **Skipped:** `CAInventory.IncludeSensitiveMethodDetails` is not true (default false), or no member users were returned. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `users` and `users/{id}/authentication/methods`; settings `CAInventory.IncludeSensitiveMethodDetails`, optional `CAInventory.TenantId`.

**Not proven:** Only method types are listed; phone numbers and other method data are not included.

<!--- Results --->
%TestResult%
