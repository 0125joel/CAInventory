Determines whether the log-dependent controls carry meaning: is the effective window equal to the desired one, and are there diagnostic settings. A window shorter than requested doesn't make log conclusions useless, but it does make them less far-reaching.

**Review question:** Will this let you demonstrate what happened later?

**How to read the result**
- **Passed:** The effective retention covers the requested days and a diagnostic workspace streams SignInLogs (this does not prove complete collection).
- **Failed:** The retention is shorter than requested, no diagnostic workspace is configured (only Graph retention is available; a workspace that no longer exists counts as absent, and the finding names it), or the workspace does not list SignInLogs.
- **Skipped:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset) (Maester reason NotConnectedAzure). Also when the retention cannot be determined or a read fails (a workspace that no longer exists is not a failed read).

**Needs:** Azure ARM via Read-CAInvArm (Entra diagnostic settings, workspace, SigninLogs table), with an Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset). Maester settings `CAInventory.LookbackDays` (default 90) and `CAInventory.WorkspaceId` (or the `CA.Inv.LogAnalytics` connection) to pin a workspace; when empty, the one workspace that receives the Entra sign-in logs is used. SigninLogs table retention is used when set, otherwise the workspace default. A workspace that no longer exists counts as absent. Without diagnostic workspace: Graph `subscribedSkus`.

**Not proven:** retention and diagnostic settings alone cannot prove complete collection or queryable history. Evidence-10 looks for gaps in the logs. Only the `SignInLogs` category (interactive sign-ins) is checked; `NonInteractiveUserSignInLogs` is not.

## How to fix

The result says which part is missing.

- **No workspace receives the sign-in logs, or SignInLogs is missing:** in the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Monitoring & health** > **Diagnostic settings** and send **SignInLogs** to a Log Analytics workspace. Select **NonInteractiveUserSignInLogs** too: other checks use it.
- **Logs are not kept long enough:** raise the retention of the workspace, or lower `CAInventory.LookbackDays`. See `MP.CA.Inv.Evidence-05`.

**Skipped because Azure is not connected:** connect with an account that may read the diagnostic settings and the workspace (see **Needs**), and run the test again.

See [Configure diagnostic settings](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings).

<!--- Results --->
%TestResult%
