Counts the non-human identities and shows which ones Conditional Access can reach. User policies never apply to them. Conditional Access for workload identities covers only single-tenant apps registered in your own tenant and needs Workload ID Premium; Microsoft, third-party and multitenant apps and managed identities are not covered, and Microsoft suggests access reviews for managed identities.

**How to read the result**
- **Skipped (Inventory, not a control):** At least one service principal is returned. The table splits them into apps registered in this tenant, other apps, managed identities and other types.
- **Skipped:** The service principals cannot be read. Also when no service principals are returned.

**Needs:** Graph `servicePrincipals` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** This is a count only: it does not show whether a policy targets these identities. Whether an app registered here is single-tenant is not read (that is on the application object), so the first row is an upper bound.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

For the apps that are registered in your tenant you can create a Conditional Access policy for workload identities, for example to block them outside known locations. That needs Workload Identities Premium. For managed identities and other apps, limit what they may do: review their roles and permissions.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
