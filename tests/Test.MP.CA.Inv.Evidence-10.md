Checks whether the Log Analytics workspace missed sign-in logs in the window, when, and why if the workspace says so. When a workspace reaches its daily cap it stops collecting for the rest of that day, and an export can stop without any message. Those hours are gone: every query, alert and Microsoft Sentinel rule on this workspace misses them.

**Review question:** Would you notice it if a day of sign-in logs were missing?

**How to read the result**
- **Passed:** the workspace reported no stop or drop of ingestion, and there is no silent period in which Graph does hold sign-ins. A daily cap that was not reached is shown and does not fail the check.
- **Failed:** the workspace reported that the daily cap stopped collection or that the ingestion rate limit dropped data, or the non-interactive log is silent in a period in which Graph does hold sign-ins. The table lists each gap in UTC, newest first. After a stop the log can stay incomplete for a few hours more, so the real loss can be larger than the hours listed. The rate limit message counts for the whole workspace: it does not say which table lost data.
- **Skipped:** no workspace receives the sign-in logs, the messages or the non-interactive log cannot be read, the workspace does not receive `SignInLogs` and `NonInteractiveUserSignInLogs`, the `Operation` table is kept shorter than the window, or a silent period is too old to compare with Graph. In a small tenant that is quiet for a day now and then, a window longer than Graph keeps therefore often gives Skipped. A gap that is proven stays Failed.

**How to fix:** raise or remove the daily cap (workspace, Usage and estimated costs, Daily cap), or send less data to the workspace. For a gap without a reported cause, check the Entra diagnostic setting. Microsoft advises an alert for when the daily cap is reached. See [Set daily cap on Log Analytics workspace](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/daily-cap) and [Monitor operational issues in your workspace](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/monitor-workspace).

**Needs:** Azure ARM with an Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset), read access to the `Operation` and `AADNonInteractiveUserSignInLogs` tables (for example Log Analytics Reader), and Graph `AuditLog.Read.All` for the comparison. Settings `CAInventory.LookbackDays` (default 90) and `CAInventory.WorkspaceId`.

**Not proven:** that every single sign-in arrived. A few missing rows in a busy hour, and rows that a transformation filters out, are not seen. Short quiet periods are not reported, because small tenants have them every day. Graph keeps sign-ins for 7 days, or 30 with Entra ID P1, so an older silent period cannot be compared. Graph is asked about at most 40 silent periods; a smaller one on days Graph still keeps counts as quiet when Graph confirmed a longer one, and the result says how many. Silence is judged on the non-interactive log, which is almost never quiet; the interactive log is not judged on its own. The time before the export started, its first day and the last two hours are not judged. Only the workspace of this run is checked; the result names the other workspaces that receive sign-in logs. To check one of those, select its subscription or set `CAInventory.WorkspaceId`.

<!--- Results --->
%TestResult%
