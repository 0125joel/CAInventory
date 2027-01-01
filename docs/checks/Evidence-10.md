# Evidence-10: No gaps in the sign-in logs

Checks whether the Log Analytics workspace missed sign-in logs in the window, when that was, and why if the workspace says so.

When a workspace reaches its daily cap, it stops collecting until the cap resets the next day. An export can also stop without any message. What was not collected is gone: every query, alert and Microsoft Sentinel rule on this workspace misses it.

This is our own rule. Microsoft Learn describes these events and their effect; no published source tests them.

**Review question:** Would you notice it if a day of sign-in logs were missing?

**How to read the result**
- **Passed:** The workspace reported no stop or drop of data, and there is no silent period in which Graph does hold sign-ins. Silent periods are judged only on the days Graph still keeps; older days are named under **Not assessed**. A daily cap that was not reached is shown and does not fail the check.
- **Passed** also when no workspace receives the sign-in logs: the diagnostic settings were read, and `MP.CA.Inv.Evidence-06` judges how long the sign-in logs are kept.
- **Failed:** One of three things happened: the daily cap stopped collection, the ingestion rate limit dropped data, or the log is silent in a period in which Graph does hold sign-ins. The table lists each gap in UTC, newest first.
- **Investigate:** A gap could not be ruled out. The reason is one of these: `SignInLogs` or `NonInteractiveUserSignInLogs` is not sent to the workspace, its messages or logs cannot be read, the `Operation` table is kept shorter than the window, or Graph could not be read for a silent period.

**Good to know**
- After a stop the log can stay incomplete for a few hours more, so the real loss can be larger than the hours listed.
- The rate limit message counts for the whole workspace. It does not say which table lost data.
- What the workspace reported itself, such as a daily cap, counts over the whole window.

**Needs:** Azure ARM with an Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset), read access to the `Operation` and `AADNonInteractiveUserSignInLogs` tables (for example Log Analytics Reader), and Graph `AuditLog.Read.All` for the comparison. Settings `CAInventory.LookbackDays` (default 90) and `CAInventory.WorkspaceId`.

**Not proven:** That every single sign-in arrived. A few missing rows in a busy hour, and rows that a transformation filters out, are not seen. Short quiet periods are not reported, because small tenants have them every day. Graph keeps sign-ins for 7 days, or 30 with Entra ID P1, so an older silent period cannot be compared and is not assessed.

Graph is asked about at most 40 silent periods; a smaller one on days Graph still keeps counts as quiet when Graph confirmed a longer one, and the result says how many. Silence is judged on the non-interactive log, which is almost never quiet; the interactive log is not judged on its own.

The time before the export started, its first day and the last two hours are not judged. Only the workspace of this run is checked; the result names the other workspaces that receive sign-in logs, and a workspace that this account cannot read.
