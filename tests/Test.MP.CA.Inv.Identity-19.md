Subtracts the confirmed emergency accounts from the number of permanent Global Administrators, so you can see how many people work day in, day out with a standing Global Admin role. Identity-09 counts every person with Global Administrator, permanent and eligible, against Microsoft's fewer than five. This check does the subtraction for real. It passes no judgment of its own: Microsoft draws its line at the total assignment count, not at this derived figure, so a threshold of its own would be a guess. Without confirmed emergency accounts the outcome stays Not assessed, because an unconfirmed set is different from an empty set. If there are zero permanent assignments, the outcome is simply zero: the subtraction is then moot and there is nothing to confirm.

**How to read the result**
- **Passed:** No permanent Global Administrator user assignment exists, or the day-to-day administrators (those not in the configured emergency accounts) were inventoried.
- **Investigate:** An assignment has no principal type.
- **Skipped:** Permanent assignments exist but no emergency accounts are configured. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph directory role definitions, active role schedule instances, `users/{id}` for configured accounts (Read-CAInvGraph). Settings `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn`, `CAInventory.TenantId`.

**Not proven:** No numeric threshold is applied, so the count is information and never fails. Emergency-access readiness is assessed separately.

<!--- Results --->
%TestResult%
