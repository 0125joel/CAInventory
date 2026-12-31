# Emergency-09: Break-glass uses the .onmicrosoft.com domain

Microsoft recommends the .onmicrosoft.com domain for the user principal name of an emergency account. Then it does not depend on federation or your own domain, which may be what fails when you need it.

This is separate from being cloud-only (Emergency-02): a cloud-only account can still use your custom domain.

**Review question:** Does this emergency account have a UPN on the .onmicrosoft.com domain, or on the .onmicrosoft.us domain of US Government?

**How to read the result**
- **Passed:** every configured emergency account has a user principal name ending in `.onmicrosoft.com` or `.onmicrosoft.us` (US Government). The domain of Microsoft Azure operated by 21Vianet (China) is not recognized.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when a Graph read fails.
- **Failed:** at least one configured account uses another UPN domain.

**Needs:** Graph (`users/{id}`). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The table shows each account's UPN domain.

**Not proven:** only the UPN domain suffix is checked; the rationale is avoiding custom-domain federation and DNS dependencies.
