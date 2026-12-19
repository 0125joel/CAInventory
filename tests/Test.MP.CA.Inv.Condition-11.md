Only when Condition-09 actually finds legacy usage: pulls a breakdown via Log Analytics (KQL) of which users, apps, and device types use legacy authentication, so you know who needs to migrate first before you block legacy auth. Uses the exact same legacy clientApp list as Condition-09. Requires Log Analytics (through the Azure connection or the optional `CA.Inv.LogAnalytics` connection); without it the result is Skipped.

**How to read the result**
- **Skipped:** always, because this is a breakdown only and the verdict is Condition-09's. When Graph sign-ins show a successful known legacy-client sign-in and the Log Analytics query returned at least one row, the result shows the breakdown. Without a breakdown: Graph returned no sign-ins, or none were successful legacy-client sign-ins. Also when the data could not be read (including a missing or expired Log Analytics connection). Also when the workspace query returned no rows.

**Needs:** Graph `auditLogs/signIns`; Log Analytics through the Azure connection or the optional `CA.Inv.LogAnalytics` connection (`SigninLogs`, `AADNonInteractiveUserSignInLogs`); `CAInventory.LookbackDays` (default 90, 1 to 90), `CAInventory.WorkspaceId`, `CAInventory.TenantId`.

**Not proven:** complete log collection or retention; results are limited to the top 200 rows.

<!--- Results --->
%TestResult%
