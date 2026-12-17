Microsoft recommends the .onmicrosoft.com domain for an emergency account's UPN, separate from being cloud-only (Emergency-02): Microsoft recommends it so the account has no dependency on federation or your own domain, which may be exactly what fails when you need break-glass. A cloud-only account can still have a UPN on your custom domain and then misses that independence.

**Review question:** Does this emergency account have a UPN on the .onmicrosoft.com domain?

**How to read the result**
- **Passed:** every configured emergency account has a user principal name ending in `.onmicrosoft.com`.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** at least one configured account uses another UPN domain.

**Needs:** Graph (`users/{id}`). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The result shows each account's UPN domain.

**Not proven:** only the UPN domain suffix is checked; the rationale is avoiding custom-domain federation and DNS dependencies.

<!--- Results --->
%TestResult%
