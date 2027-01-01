# Evidence-05: Effective log window (retention)

The window you can use for usage analysis.

- With a readable Log Analytics workspace, the window runs up to the workspace retention, capped by `CAInventory.LookbackDays`.
- Without one, Graph retention applies: seven days on Entra ID Free, thirty on P1 and P2.

Security signals have their own tables (risky sign-ins 7, 30 or 90 days by license; risky users no limit). This window is about audit and sign-in logs.

**Review question:** Is this the window you expected to see?

**How to read the result**
- **Inventory, not a control:** the window is shown, not judged. The table shows the retention next to your lookback. A workspace in the diagnostic settings that no longer exists (Azure answers 404 ResourceNotFound) is treated as absent: the Graph retention applies and the finding names the workspace that is gone. A workspace that does not receive the sign-in logs does not count; then the time that Entra keeps them applies. `MP.CA.Inv.Evidence-06` judges whether the retention covers your lookback.
- A workspace that this account cannot read is named, and another workspace that gets the same sign-in logs is used.
- **Investigate:** the window cannot be determined (invalid lookback or retention, several diagnostic workspaces without a selected one, a configured workspace not found, another ARM read fails, or no readable workspace gets the same sign-in logs).
- **Investigate:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset).

**Needs:** Azure ARM via Read-CAInvArm (Entra diagnostic settings, workspace, SigninLogs table), with an Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset). Maester settings `CAInventory.LookbackDays` (default 90) and `CAInventory.WorkspaceId` (or the `CA.Inv.LogAnalytics` connection) to pin a workspace; when empty, the one workspace that receives the Entra sign-in logs is used. SigninLogs table retention is used when set, otherwise the workspace default. A workspace that no longer exists counts as absent. Without diagnostic workspace: Graph `subscribedSkus` (30 days with Entra ID P1, else 7).

**Not proven:** retention does not establish log collection or queryable history.
