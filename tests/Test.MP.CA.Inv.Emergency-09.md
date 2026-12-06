Microsoft recommends the .onmicrosoft.com domain for an emergency account's UPN, separate from being cloud-only (Emergency-02): that domain cannot be federated and does not depend on DNS, so it keeps working if an outage in your own domain or federation is exactly the reason you need break-glass. A cloud-only account can still have a UPN on your custom domain and then misses that independence.

**Review question:** Does this emergency account have a UPN on the .onmicrosoft.com domain?

**How to read the result**
- **Passed:** every configured emergency account has a user principal name ending in `.onmicrosoft.com`.
- **Investigate:** a Graph read fails.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn).
- **Failed:** at least one configured account uses another UPN domain.

**Needs:** Graph (`users/{id}`). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

**Not proven:** only the UPN domain suffix is checked; the rationale is avoiding custom-domain federation and DNS dependencies.

<!--- Results --->
%TestResult%
