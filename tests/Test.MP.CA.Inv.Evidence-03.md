Counts the Conditional Access-related policy changes within the window. During a migration, the change history is the evidence that the baseline came about in a controlled way; undocumented changes are a governance risk.

**How to read the result**
- **Skipped (Inventory, not a control):** At least one Conditional Access related change was found, or no changes were found in the audit window (measured, not assessed for change control).
- **Skipped:** The lookback setting is outside 1 to 90, the license cannot be determined, or a Graph read fails.

**Needs:** Graph (`auditLogs/directoryAudits` for category Policy, `subscribedSkus` for the license). Maester setting `CAInventory.LookbackDays` (default 90), capped at 30 days with Entra ID P1 or P2 and 7 days otherwise; optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** the changes are only inventoried; review them against the change process. No changes is not evidence of change-control effectiveness.

## How to fix

Nothing to fix: this check only counts or lists, it does not judge.

Compare the changes with your own change process: is each one known, who made it and why? Changes that nobody knows need an investigation. To get a more secure way of changing policies, see `MP.CA.Inv.Identity-13`.

**Skipped because data could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
