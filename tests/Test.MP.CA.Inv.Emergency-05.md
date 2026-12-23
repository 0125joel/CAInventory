Checks whether the emergency account was tested recently, within the log window. An emergency account that is never tested often turns out not to work in a crisis: an expired credential, a missing method. Microsoft states a cadence: validate that it works at least every ninety days, and again after changes to IT staff or subscriptions. Testing is the only way to avoid finding that out at the worst possible moment.

**How to read the result**
- **Passed:** every configured emergency account has a last interactive sign-in within the lookback window.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when a last sign-in timestamp is invalid, the lookback setting is invalid, or a Graph read fails, and no other account has a proven gap.
- **Failed:** at least one configured account has no interactive sign-in within the window, including an account that never signed in (Graph then omits `signInActivity`, as in the CAInventory source).

**Needs:** Graph (`users/{id}` with `signInActivity`). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; `CAInventory.LookbackDays` (default 90, between 1 and 90); optionally `CAInventory.TenantId`.

The result shows the last interactive sign-in date per account.

**Not proven:** a timestamp does not prove a successful or documented emergency test, nor any log-retention period.

## How to fix

1. Sign in with each emergency account in the table, from a browser, with the key or certificate that you would use in an emergency.
2. Check that you can open the Entra admin center and see the Conditional Access policies.
3. Check that your alert for this account went off.
4. Write down the date and who tested, and put the key back in its place.

Repeat this at least every 90 days, and after changes in the IT staff.

**No emergency accounts configured:** set `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. The pack never guesses which accounts these are.

See [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).

<!--- Results --->
%TestResult%
