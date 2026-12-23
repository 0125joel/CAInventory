Summarizes the sign-ins within the window: total, failed, and with CA applied. The sign-ins feed the method matrix and the legacy auth check. Not seeing something within the window is not proof of non-use.

**How to read the result**
- **Skipped (Inventory, not a control):** interactive sign-ins were returned for the window and every one has a status code.
- **Skipped:** The lookback setting is outside 1 to 90 or a Graph read fails. Also when no sign-ins were returned, or some lack a status code.

**Needs:** Graph (`auditLogs/signIns`). Maester setting `CAInventory.LookbackDays` (default 90); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** the numbers do not show that the log is complete.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

If no sign-ins were returned, check that the tenant has Entra ID P1 and that `CAInventory.LookbackDays` is right.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
