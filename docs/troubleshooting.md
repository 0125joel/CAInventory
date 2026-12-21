# Troubleshooting

| Symptom | Fix |
| --- | --- |
| `Several workspaces receive Entra logs` in `Auth-05..07` and `Evidence-05..06` | Select the subscription of the workspace to use (`Set-AzContext -Subscription ...`), or set `CAInventory.WorkspaceId`. `Evidence-04` lists the workspaces. |
| `Evidence-04..06` or `Auth-05..07` cannot find the workspace | `CAInventory.WorkspaceId` must be the Workspace ID (a GUID) from the workspace Overview, not the `/subscriptions/...` resource ID. |
| `Forbidden` on `Evidence-07`, `Identity-15` or `Identity-18` | The tenant has no Entra ID P2, or the account lacks a role that reads risk data, such as Security Reader. |
| `Microsoft Graph refused to return ...` on another check | The result names the permission when it is known. Sign in again with `Connect-Maester`, which requests every permission in `maester-pack.json`; an administrator may have to consent. |
| Tenant mismatch on the Azure checks | Connect Graph and Azure to the same tenant, and to `CAInventory.TenantId` when set. |
| `Emergency-02..09` are `Skipped` | Set `CAInventory.EmergencyAccountUpn` or `CAInventory.EmergencyAccountId`. When they are set, `Emergency-01` names the accounts that do not exist in the tenant. |
| No report pages | Run with `-Pack CA.Inv`, or add `MP.CA.Inv.Report-01` to `-TestId`. `-RedactUserIdentity` and `CAInventory.AttachReport = false` leave them out. |
| `HTTP 404` for a workspace in `Evidence-04..06`, `Auth-05..07` or on the Policy impact page | The Entra diagnostic settings point to a workspace Azure does not find. When Azure says the resource does not exist, `Evidence-05`, `Evidence-06` and `Auth-05..07` treat the workspace as absent and use the sign-in log from Graph; remove it from the diagnostic settings. Otherwise check whether your account has a role on its subscription. |
| `Policy impact says Log Analytics misses part of the window` | Most likely the daily cap of the workspace stopped ingestion in those hours. Look under Usage and estimated costs, Daily cap, of the workspace; raise the cap or reduce the ingestion. Other logs were not collected in those hours either. The page names the periods and the times the cap was reached. |
| `Report-01` takes minutes | The Policy impact page reads the non-interactive sign-ins from Graph. Connect Azure and select a workspace, so it can read them from Log Analytics. The page says why Graph was used. |
| `'CA.Inv.LogAnalytics' is not a service Maester knows` | Install the pack before `Connect-Maester -Service CA.Inv.LogAnalytics`. The connector is optional. |
| `Maester 2.x is also installed` | `Uninstall-Module Maester -MaximumVersion 2.99.99 -AllVersions`, then restart PowerShell. |
| Upgrading from a build with code `CAI` | `Uninstall-MtPack -Id 0125joel.cainventory`, then rename `CAI.LogAnalytics` to `CA.Inv.LogAnalytics` under `Connections`. |
