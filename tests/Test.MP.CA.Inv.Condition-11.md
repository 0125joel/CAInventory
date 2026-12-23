Only when Condition-09 actually finds legacy usage: a breakdown of which users, apps, client apps and device systems use legacy authentication, so you know who needs to migrate first before you block legacy auth. It reads the same rows as Condition-09, from Graph: the successful legacy sign-ins of the interactive log (`CAInventory.LookbackDays`) and of the non-interactive log (`CAInventory.ImpactLookbackDays`). It uses the same legacy client list as Condition-09. It does not read Log Analytics.

**How to read the result**
- **Skipped:** always, because this is a breakdown only and the verdict is Condition-09's. When successful legacy sign-ins are found, the table shows one row per user, app, client app, device system and log (Interactive or Non-interactive), with the sign-ins and the last time seen. The table shows the first 200 rows by sign-ins; the user and app counts in the summary cover all rows. Each log's window is named in the summary.
- **Skipped without a breakdown:** Graph returned no sign-ins, or none were successful legacy-client sign-ins in either log. Also when the interactive sign-ins could not be read. When the non-interactive sign-ins could not be read (`Non-interactive sign-ins not read`), or the non-interactive log returned no sign-ins at all (`No non-interactive sign-ins returned`), the summary says so.
- **Investigate:** a setting is not valid.

**Needs:** Graph `auditLogs/signIns` (`AuditLog.Read.All`) for both logs; `CAInventory.LookbackDays` (default 90, 1 to 90) and `CAInventory.ImpactLookbackDays` (default 14, 1 to 30); `CAInventory.TenantId`. No Log Analytics is needed for this check.

**Not proven:** complete log collection or retention; the breakdown only shows what Graph returns, and the non-interactive log only what that log holds for the window.

## How to fix

This table is your list of work for `MP.CA.Inv.Condition-09`: it has no verdict of its own.

1. Start with the rows with the most sign-ins and the most recent date.
2. Move the user or app to a client with modern authentication. `MP.CA.Inv.Condition-09` says how for each kind of source.
3. Block legacy authentication when the list is empty (`MP.CA.Inv.Condition-10`).

**No breakdown because sign-ins could not be read:** give the account or app that runs the test what **Needs** lists, and run the test again.

<!--- Results --->
%TestResult%
