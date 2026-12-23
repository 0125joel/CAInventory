# Emergency-05: Recent test sign-in for break-glass

Checks whether the emergency account was tested recently, within the log window. An emergency account that is never tested often turns out not to work in a crisis: an expired credential, a missing method. Microsoft states a cadence: validate that it works at least every ninety days, and again after changes to IT staff or subscriptions. Testing is the only way to avoid finding that out at the worst possible moment.

**How to read the result**
- **Passed:** every configured emergency account has a last interactive sign-in within the lookback window.
- **Skipped:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when a last sign-in timestamp is invalid, the lookback setting is invalid, or a Graph read fails, and no other account has a proven gap.
- **Failed:** at least one configured account has no interactive sign-in within the window, including an account that never signed in (Graph then omits `signInActivity`, as in the CAInventory source).

**Needs:** Graph (`users/{id}` with `signInActivity`). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; `CAInventory.LookbackDays` (default 90, between 1 and 90); optionally `CAInventory.TenantId`.

The table shows the last interactive sign-in date per account.

**Not proven:** a timestamp does not prove a successful or documented emergency test, nor any log-retention period.
