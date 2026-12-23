Records who the tenant is and which domains are verified. Baseline context. Pay particular attention to federated and onmicrosoft domains, since they help determine what your break-glass setup should look like.

**How to read the result**
- **Skipped (Inventory, not a control):** Exactly one organization object is returned.
- **Skipped:** The organization cannot be read or does not return exactly one object.

**Needs:** Graph `organization` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Federation and emergency-access design; this check only lists the tenant and its verified domains.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

Look at the domains yourself: `MP.CA.Inv.Auth-18` judges how a federated domain handles MFA, and `MP.CA.Inv.Emergency-09` checks that emergency accounts use the .onmicrosoft.com domain.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
