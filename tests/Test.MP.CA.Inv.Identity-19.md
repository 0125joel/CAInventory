Subtracts the confirmed emergency accounts from the number of permanent Global Administrators, so you can see how many people work day in, day out with a standing Global Admin role. Identity-09 counts the total and its text assumes two of those are emergency accounts; that check cannot verify that assumption, since it runs before the emergency accounts are determined. This check does the subtraction for real. It passes no judgment of its own: Microsoft draws its line at the total assignment count, not at this derived figure, so a threshold of its own would be a guess. Without confirmed emergency accounts the outcome stays Not assessed, because an unconfirmed set is different from an empty set. If there are zero permanent assignments, the outcome is simply zero: the subtraction is then moot and there is nothing to confirm.

**How to read the result**
- **Passed:** No permanent Global Administrator user assignment exists, or the day-to-day administrators (those not in the configured emergency accounts) were inventoried.
- **Investigate:** An assignment has no principal type, or data cannot be read. Skipped when permanent assignments exist but no emergency accounts are configured.

**Needs:** Graph directory role definitions, active role schedule instances, `users/{id}` for configured accounts (Read-CAInvGraph). Settings `CAInventory.EmergencyAccountId`, `CAInventory.EmergencyAccountUpn`, `CAInventory.TenantId`.

**Not proven:** No numeric threshold is applied, so the count is information and never fails. Emergency-access readiness is assessed separately.

<!--- Results --->
%TestResult%
