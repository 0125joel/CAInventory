# Troubleshooting

| Symptom | Fix |
| --- | --- |
| `Several workspaces receive Entra logs` in `Auth-05..07` and `Evidence-05..06` | Select the subscription of the workspace to use (`Set-AzContext -Subscription ...`), or set `CAInventory.WorkspaceId`. `Evidence-04` lists the workspaces. |
| `Evidence-04..06` or `Auth-05..07` cannot find the workspace | `CAInventory.WorkspaceId` must be the Workspace ID (a GUID) from the workspace Overview, not the `/subscriptions/...` resource ID. |
| `Forbidden` on `Evidence-07`, `Identity-15` or `Identity-18` | The tenant has no Entra ID P2, or the account lacks a role that reads risk data, such as Security Reader. |
| Tenant mismatch on the Azure checks | Connect Graph and Azure to the same tenant, and to `CAInventory.TenantId` when set. |
| `Emergency-02..09` are `Skipped` | Set `CAInventory.EmergencyAccountUpn` or `CAInventory.EmergencyAccountId`. |
| No report pages | Run with `-Pack CA.Inv`, or add `MP.CA.Inv.Report-01` to `-TestId`. `-RedactUserIdentity` and `CAInventory.AttachReport = false` leave them out. |
| `Report-01` takes minutes | The Policy impact page reads the non-interactive sign-ins from Graph. Connect Azure and select a workspace, so it can read them from Log Analytics. The page says why Graph was used. |
| Sign-in checks are `Skipped` with `too many sign-ins in the window` | More than 1,000,000 sign-ins, interactive and non-interactive together. Lower `CAInventory.LookbackDays` (checks) or `CAInventory.ImpactLookbackDays` (Policy impact page). |
| `'CA.Inv.LogAnalytics' is not a service Maester knows` | Install the pack before `Connect-Maester -Service CA.Inv.LogAnalytics`. The connector is optional. |
| `Maester 2.x is also installed` | `Uninstall-Module Maester -MaximumVersion 2.99.99 -AllVersions`, then restart PowerShell. |
| Upgrading from a build with code `CAI` | `Uninstall-MtPack -Id 0125joel.cainventory`, then rename `CAI.LogAnalytics` to `CA.Inv.LogAnalytics` under `Connections`. |
