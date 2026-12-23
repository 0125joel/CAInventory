Microsoft recommends the .onmicrosoft.com domain for an emergency account's UPN, separate from being cloud-only (Emergency-02): Microsoft recommends it so the account has no dependency on federation or your own domain, which may be exactly what fails when you need break-glass. A cloud-only account can still have a UPN on your custom domain and then misses that independence.

**Review question:** Does this emergency account have a UPN on the .onmicrosoft.com domain?

**How to read the result**
- **Passed:** every configured emergency account has a user principal name ending in `.onmicrosoft.com`.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when a Graph read fails.
- **Failed:** at least one configured account uses another UPN domain.

**Needs:** Graph (`users/{id}`). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

The result shows each account's UPN domain.

**Not proven:** only the UPN domain suffix is checked; the rationale is avoiding custom-domain federation and DNS dependencies.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Users** and open the account in the table.
2. Change the user principal name to your .onmicrosoft.com domain.
3. Update `CAInventory.EmergencyAccountUpn` if you use it. With `CAInventory.EmergencyAccountId` nothing changes.
4. Update the written procedure, and sign in once to test the account and its key.

A passkey can still show the old name. If signing in fails, register the key again.

**No emergency accounts configured:** set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. The pack never guesses which accounts these are.

See [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

<!--- Results --->
%TestResult%
