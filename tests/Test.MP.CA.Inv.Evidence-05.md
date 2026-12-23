The window you can actually use for usage analysis. If there's a readable Log Analytics workspace, the desired window extends up to the workspace retention, capped by `CAInventory.LookbackDays`. If there isn't, Graph retention applies and that is license-dependent: seven days on Entra ID Free, thirty on P1 and P2. If the window is shorter than requested, we say so honestly, because not measured is not the same as not used. Note that security signals have their own table (risky sign-ins seven, thirty, or ninety days depending on license; risky users with no limit); this window concerns the audit and sign-in logs.

**Review question:** Is this lookback window enough to be able to demonstrate the rollout?

**How to read the result**
- **Passed:** the effective retention is at least the requested `CAInventory.LookbackDays`. Without a diagnostic workspace the Graph retention (7 or 30 days) applies, so a longer lookback gives Failed. The finding shows the retention next to your lookback. A workspace in the diagnostic settings that no longer exists (Azure answers 404 ResourceNotFound) is treated as absent: the Graph retention applies and the finding names the workspace that is gone.
- **Failed:** the retention is shorter than requested.
- **Skipped:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset) (Maester reason NotConnectedAzure). Also when the window cannot be determined (invalid lookback or retention, several diagnostic workspaces without a selected one, a configured workspace not found, an ARM read fails other than a workspace that no longer exists).

**Needs:** Azure ARM via Read-CAInvArm (Entra diagnostic settings, workspace, SigninLogs table), with an Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset). Maester settings `CAInventory.LookbackDays` (default 90) and `CAInventory.WorkspaceId` (or the `CA.Inv.LogAnalytics` connection) to pin a workspace; when empty, the one workspace that receives the Entra sign-in logs is used. SigninLogs table retention is used when set, otherwise the workspace default. A workspace that no longer exists counts as absent. Without diagnostic workspace: Graph `subscribedSkus` (30 days with Entra ID P1, else 7).

**Not proven:** retention does not establish log collection or queryable history.

## How to fix

Choose one of these:

- **Keep logs longer:** in the [Azure portal](https://portal.azure.com), open the Log Analytics workspace and raise the retention of the tables `SigninLogs`, `AADNonInteractiveUserSignInLogs` and `AuditLogs`. Older logs do not come back; the window grows from now on.
- **No workspace yet:** send the logs to one (`MP.CA.Inv.Evidence-04`).
- **You need less:** lower `CAInventory.LookbackDays` to the days you really have.

**Several workspaces:** name the one to use in the settings, see `docs/configuration.md`.

**Skipped because Azure is not connected:** connect with an account that may read the diagnostic settings and the workspace (see **Needs**), and run the test again.

See [Manage data retention in a Log Analytics workspace](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-retention-configure).

<!--- Results --->
%TestResult%
