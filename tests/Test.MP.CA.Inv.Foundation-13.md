Counts the service principals and app registrations. Baseline context for the size of the app landscape that falls under, or is excluded from, Conditional Access.

**How to read the result**
- **Skipped (Inventory, not a control):** Both the service principals and the app registrations could be read; the test only counts them.
- **Skipped:** Either list cannot be read.

**Needs:** Graph `servicePrincipals` and `applications` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** The counts do not establish CA coverage.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

To see which apps are left out of a policy, look at `MP.CA.Inv.Foundation-12`. To see which service principals Conditional Access can reach, look at `MP.CA.Inv.Identity-17`.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
