# Identity-17: Workload identity population

Counts the non-human identities and shows which ones Conditional Access can reach. User policies never apply to them. Conditional Access for workload identities covers only single-tenant apps registered in your own tenant and needs Workload ID Premium; Microsoft, third-party and multitenant apps and managed identities are not covered, and Microsoft suggests access reviews for managed identities.

**How to read the result**
- **Skipped (Inventory, not a control):** At least one service principal is returned. The table splits them into apps registered in this tenant, other apps, managed identities and other types.
- **Skipped:** The service principals cannot be read. Also when no service principals are returned.

The raw data holds the counts and up to 200 apps that are registered in this tenant.

**Needs:** Graph `servicePrincipals` and `organization` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is a count only: it does not show whether a policy targets these identities. Whether an app registered here is single-tenant is not read (that is on the application object), so the first row is an upper bound.
