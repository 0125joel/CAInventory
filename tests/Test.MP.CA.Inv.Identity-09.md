Counts the users with a standing Global Administrator role, i.e. not the temporary ones via PIM. Too many standing admins enlarges your attack surface. Microsoft recommends assigning the role to fewer than five people and itself shows a warning card on the Entra overview page from five assignments onward; this check follows that threshold and treats one to four permanent Global Admins as OK. How many of these admins are day-to-day admins and how many are emergency accounts is worked out by Identity-19, which runs later and does know the confirmed emergency account set. For the day-to-day admins: preferably eligible via PIM.

**Review question:** Are all of these permanent Global Administrators actually needed?

**How to read the result**
- **Passed:** One to four permanent Global Administrator user assignments. Permanent means Assigned with no end date; the table also lists Eligible and Activated assignments, which do not count.
- **Investigate:** Zero, or five or more, permanent assignments, or the role data cannot be read.

**Needs:** Graph directory role definitions, active and eligible role schedule instances (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Activated and Eligible assignments are not counted as permanent, and group or service principal assignments are not counted at all.

<!--- Results --->
%TestResult%
