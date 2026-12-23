Checks whether the Log Analytics workspace missed sign-in logs in the window, when that was, and why if the workspace says so.

When a workspace reaches its daily cap, it stops collecting until the cap resets the next day. An export can also stop without any message. What was not collected is gone: every query, alert and Microsoft Sentinel rule on this workspace misses it.

This is our own rule. Microsoft Learn describes these events and their effect; no published source tests them.

**Review question:** Would you notice it if a day of sign-in logs were missing?

**How to read the result**
- **Passed:** The workspace reported no stop or drop of data, and there is no silent period in which Graph does hold sign-ins. A daily cap that was not reached is shown and does not fail the check.
- **Failed:** One of three things happened: the daily cap stopped collection, the ingestion rate limit dropped data, or the log is silent in a period in which Graph does hold sign-ins. The table lists each gap in UTC, newest first.
- **Skipped:** A gap could not be ruled out. The reason is one of these: no workspace receives the sign-in logs, `SignInLogs` or `NonInteractiveUserSignInLogs` is not sent to it, its messages or logs cannot be read, the `Operation` table is kept shorter than the window, or a silent period is too old to compare with Graph.

**Good to know**
- After a stop the log can stay incomplete for a few hours more, so the real loss can be larger than the hours listed.
- The rate limit message counts for the whole workspace. It does not say which table lost data.
- A small tenant that is quiet for a day now and then often gets Skipped when the window is longer than Graph keeps sign-ins. A gap that is proven stays Failed.

**Needs:** Azure ARM with an Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset), read access to the `Operation` and `AADNonInteractiveUserSignInLogs` tables (for example Log Analytics Reader), and Graph `AuditLog.Read.All` for the comparison. Settings `CAInventory.LookbackDays` (default 90) and `CAInventory.WorkspaceId`.

**Not proven:** That every single sign-in arrived. A few missing rows in a busy hour, and rows that a transformation filters out, are not seen. Short quiet periods are not reported, because small tenants have them every day. Graph keeps sign-ins for 7 days, or 30 with Entra ID P1, so an older silent period cannot be compared. Graph is asked about at most 40 silent periods; a smaller one on days Graph still keeps counts as quiet when Graph confirmed a longer one, and the result says how many. Silence is judged on the non-interactive log, which is almost never quiet; the interactive log is not judged on its own. The time before the export started, its first day and the last two hours are not judged. Only the workspace of this run is checked; the result names the other workspaces that receive sign-in logs.

## How to fix

Data that was not collected cannot be brought back. These steps prevent the next gap. The check stays Failed until the gap is older than the window (`CAInventory.LookbackDays`).

**Daily cap reached:** in the Azure portal, open the workspace, go to **Usage and estimated costs** > **Daily cap**, and raise it or turn it off. Microsoft advises against the cap as a way to save costs. Find out which table grew, and filter that data before it comes in.

**Ingestion rate limit:** look in **Workspace insights** which table sends the most data, and send less of it.

**Silent period without a cause:** in the Microsoft Entra admin center, go to **Monitoring & health** > **Diagnostic settings**. Check that `SignInLogs` and `NonInteractiveUserSignInLogs` still go to this workspace, and look in the audit log whether the setting changed.

**Notice it next time:** create an alert on the event "Data collection stopped" in this workspace.

**Skipped:** send both log categories to the workspace, or give the account of this run read access to the tables that the result names. To check another workspace, set `CAInventory.WorkspaceId`.

See [Set daily cap on Log Analytics workspace](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/daily-cap) and [Monitor operational issues in your workspace](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/monitor-workspace).

<!--- Results --->
%TestResult%
