Counts the service principals and app registrations. Baseline context for the size of the app landscape that falls under, or is excluded from, Conditional Access.

**How to read the result**
- **Passed:** Both the service principals and the app registrations could be read; the test only counts them.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `servicePrincipals` and `applications` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** The counts do not establish CA coverage.

<!--- Results --->
%TestResult%
