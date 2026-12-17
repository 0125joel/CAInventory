Counts the non-human identities and shows which ones Conditional Access can reach. User policies never apply to them. Conditional Access for workload identities covers only single-tenant apps registered in your own tenant and needs Workload ID Premium; Microsoft, third-party and multitenant apps and managed identities are not covered, and Microsoft suggests access reviews for managed identities.

**How to read the result**
- **Passed:** At least one service principal is returned. The table splits them into apps registered in this tenant, other apps, managed identities and other types.
- **Investigate:** No service principals are returned.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `servicePrincipals` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is a count only: it does not show whether a policy targets these identities. Whether an app registered here is single-tenant is not read (that is on the application object), so the first row is an upper bound.

<!--- Results --->
%TestResult%
