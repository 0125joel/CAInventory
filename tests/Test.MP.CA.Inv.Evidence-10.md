Checks whether the Log Analytics workspace missed sign-in logs in the window, when, and why if the workspace says so. When a workspace reaches its daily cap it stops collecting for the rest of that day, and an export can stop without any message. Those hours are gone: every query, alert and Microsoft Sentinel rule on this workspace misses them.

**Review question:** Would you notice it if a day of sign-in logs were missing?

**How to read the result**
- **Passed:** the workspace reported no stop or drop of ingestion, and there is no silent period in which Graph does hold sign-ins. A daily cap that was not reached is shown and does not fail the check.
- **Failed:** the workspace reported that the daily cap stopped collection or that the ingestion rate limit dropped data, or the non-interactive log is silent in a period in which Graph does hold sign-ins. The table lists each gap in UTC. The rate limit message counts for the whole workspace: it does not say which table lost data.
- **Skipped:** no workspace receives the sign-in logs, the messages or the non-interactive log cannot be read, the workspace does not receive `NonInteractiveUserSignInLogs`, or a silent period is too old to compare with Graph. A gap that is proven stays Failed.

**How to fix:** raise or remove the daily cap (workspace, Usage and estimated costs, Daily cap), or send less data to the workspace. For a gap without a reported cause, check the Entra diagnostic setting. Microsoft advises an alert for when the daily cap is reached. See [Set daily cap on Log Analytics workspace](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/daily-cap) and [Monitor operational issues in your workspace](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/monitor-workspace).

**Needs:** Azure ARM with an Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset), read access to the `Operation` and `AADNonInteractiveUserSignInLogs` tables (for example Log Analytics Reader), and Graph `AuditLog.Read.All` for the comparison. Settings `CAInventory.LookbackDays` (default 90) and `CAInventory.WorkspaceId`.

**Not proven:** that every single sign-in arrived. A few missing rows in a busy hour, and rows that a transformation filters out, are not seen. Short quiet periods are not reported, because small tenants have them every day. Graph keeps sign-ins for 7 days, or 30 with Entra ID P1, so an older silent period can only be compared with that. The time before the export started and its first day are not judged. Only the workspace of this run is checked.

<!--- Results --->
%TestResult%
