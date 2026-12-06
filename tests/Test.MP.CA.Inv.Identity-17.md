Distinguishes the non-human identities: managed identities and application service principals. Those fall outside user CA but within Conditional Access for workload identities, and are a blind spot in CA standardization.

**How to read the result**
- **Passed:** At least one service principal is returned; managed identities and application service principals are counted.
- **Investigate:** No service principals are returned, or they cannot be read.

**Needs:** Graph `servicePrincipals` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Workload CA coverage.

<!--- Results --->
%TestResult%
