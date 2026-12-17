Records who the tenant is and which domains are verified. Baseline context. Pay particular attention to federated and onmicrosoft domains, since they help determine what your break-glass setup should look like.

**How to read the result**
- **Passed:** Exactly one organization object is returned.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `organization` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Federation and emergency-access design; this check only lists the tenant and its verified domains.

<!--- Results --->
%TestResult%
