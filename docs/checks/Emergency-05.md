# Emergency-05: Recent test sign-in for break-glass

Checks whether the emergency account was tested in the last 90 days. An emergency account that is never tested often turns out not to work in a crisis: an expired credential, a missing method. Microsoft states a cadence: validate that it works at least every ninety days, and again after changes to IT staff or subscriptions. Testing is the only way to avoid finding that out at the worst possible moment.

**How to read the result**
- **Passed:** every configured emergency account has both an interactive sign-in attempt and a successful sign-in in the last 90 days.
- **Investigate:** No emergency accounts are configured (CAInventory.EmergencyAccountId / CAInventory.EmergencyAccountUpn). Also when a last sign-in timestamp is invalid or a Graph read fails, and no other account has a proven gap.
- **Failed:** at least one configured account misses one of the two, including an account that never signed in (Graph then omits `signInActivity`).

**Needs:** Graph (`users/{id}` with `signInActivity`). Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; optionally `CAInventory.TenantId`.

Graph keeps two dates that each say half of it (Microsoft Learn, `signInActivity`). `lastSignInDateTime` is the last interactive attempt, also when it failed, so someone who guesses the password sets it too. `lastSuccessfulSignInDateTime` is the last success, also when it was not interactive. The check asks for both, and the table shows both per account. Graph fills the last success only since December 2023, and not for earlier sign-ins.

The window is always 90 days, the cadence of Microsoft. It does not follow `CAInventory.LookbackDays`, because the dates do not come from the sign-in logs.

**Not proven:** the two dates do not prove that one interactive sign-in was also the successful one, nor that it was a documented emergency test.
