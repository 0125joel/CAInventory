# Troubleshooting

| Symptom | Fix |
| --- | --- |
| `Several workspaces receive Entra logs` in `Auth-05..07` and `Evidence-05..06` | Select the subscription of the workspace to use (`Set-AzContext -Subscription ...`), or set `CAInventory.WorkspaceId`. `Evidence-04` lists the workspaces. |
| `Evidence-04..06` or `Auth-05..07` cannot find the workspace | `CAInventory.WorkspaceId` must be the Workspace ID (a GUID) from the workspace Overview, not the `/subscriptions/...` resource ID. |
| `Forbidden` on `Evidence-07`, `Identity-15` or `Identity-18` | The permission is missing (see [Connect with every permission](configuration.md#connect-with-every-permission)), the tenant has no Entra ID P2, or the account lacks a role that reads risk data, such as Security Reader. |
| `Microsoft Graph refused to return ...` on another check | The result names the permission when it is known. `Connect-Maester` does not request every permission of the pack. Sign in as described in [Connect with every permission](configuration.md#connect-with-every-permission); an administrator may have to consent. |
| Tenant mismatch on the Azure checks | Connect Graph and Azure to the same tenant, and to `CAInventory.TenantId` when set. |
| `Emergency-02..10` are `Investigate` because no emergency account is configured | Set `CAInventory.EmergencyAccountUpn` or `CAInventory.EmergencyAccountId`. When they are set, `Emergency-01` names the accounts that do not exist in the tenant. |
| No report pages | Run with `-Pack CA.Inv`, or add `MP.CA.Inv.Report-01` to `-TestId`. `-RedactUserIdentity` and `CAInventory.AttachReport = false` leave them out. |
| `HTTP 404` for a workspace in `Evidence-04..06`, `Auth-05..07` or on the Policy impact page | The Entra diagnostic settings point to a workspace Azure does not find. When Azure says the resource does not exist, the pack treats the workspace as absent: `Evidence-05` and `Evidence-06` look at the days that Entra itself keeps, and `Auth-05..07` are `Investigate`. Remove it from the diagnostic settings. Otherwise check whether your account has a role on its subscription. When another workspace gets the same sign-in logs, the pack uses that one, and `Evidence-05`, `Evidence-10` and `Emergency-10` name the one that could not be read. |
| `Policy impact says Microsoft Defender could not be used for every period` | The page read those periods from Graph, so the numbers are complete. `403`: the account may not hunt; it needs a role such as Security Reader. `429`: the tenant used up its hunting quota; wait for the next cycle of 15 minutes. `400`: Defender refused a query. This can pass by itself: run the page again. The [trace](#trace-a-run) holds what Defender said. |
| `Policy impact says Log Analytics misses part of the window` | Most likely the daily cap of the workspace stopped ingestion in those hours. Look under Usage and estimated costs, Daily cap, of the workspace; raise the cap or reduce the ingestion. Other logs were not collected in those hours either. The page names the periods and the times the cap was reached. |
| `Not assessed` in `Condition-09`, `Condition-11`, `Evidence-01` or `Evidence-02` | No source proves that it holds all sign-ins of those days. The result says why. Send `SignInLogs` and `NonInteractiveUserSignInLogs` to a workspace, or grant `ThreatHunting.Read.All`; days that were never stored drop out of the window in time. With `CAInventory.LookbackDays` on 30, only the days that Graph holds are judged. See [Sign-ins older than 30 days](configuration.md#sign-ins-older-than-30-days). |
| `Report-01` takes minutes | The Policy impact page reads the non-interactive sign-ins from Graph. Connect Azure and select a workspace, so it can read them from Log Analytics. The page says why Graph was used. With a workspace, Graph still reads the periods the workspace misses, and that is the slow part: a workspace that often reaches its daily cap makes the page slow. The optional permission `ThreatHunting.Read.All` lets the page read those periods from Microsoft Defender, which is faster ([configuration](configuration.md#permissions-and-licenses)). `Evidence-10` shows those periods. |
| `'CA.Inv.LogAnalytics' is not a service Maester knows` | Install the pack before `Connect-Maester -Service CA.Inv.LogAnalytics`. The connector is optional. |
| `Maester 2.x is also installed` | `Uninstall-Module Maester -MaximumVersion 2.99.99 -AllVersions`, then restart PowerShell. |
| Upgrading from a build with code `CAI` | `Uninstall-MtPack -Id 0125joel.cainventory`, then rename `CAI.LogAnalytics` to `CA.Inv.LogAnalytics` under `Connections`. |

## Trace a run

Set `CAInventory.Trace` to `true` under `GlobalSettings` in `maester-config.json` to see what a slow or failing run does. Set it back to `false` when you are done.

Each run writes one file, `test-results/CAInventory-trace-<UTC time>.log`, in the folder you run `Invoke-Maester` from, also when you use `-OutputFolder`. A line holds the UTC time, the check and what happened:

```text
2026-01-15T09:00:01.120Z [Device-03] check start
2026-01-15T09:00:01.121Z [Device-03] helper Get-CAInvLicense
2026-01-15T09:00:01.124Z [Device-03] graph start v1.0 subscribedSkus
2026-01-15T09:00:01.480Z [Device-03] graph read v1.0 subscribedSkus rows=4 seconds=0.356
2026-01-15T09:00:02.010Z [Device-03] check result Passed
2026-01-15T09:00:02.011Z [Device-03] check done seconds=0.891
```

| Line | Meaning |
| --- | --- |
| `check start`, `check result`, `check done` | One check, with its outcome, the reason of a skip and its duration. The time starts at the first step the trace sees. |
| `check error` | A fault in the check itself, with the file and line. |
| `check ended without a result` | The check stopped before it gave an outcome, for example on a time-out. The line comes when the next check starts; when the last check in the file has no `check done`, it means the same. |
| `rollout check` | A check whose outcome another check needs, such as `Report-01` for the Rollout waves page: evaluated again or reused. |
| `whatif` | A question to What If of Conditional Access about one app: how many policies the answer held, and for how many it says whether the app is in them. After `whatif failed` the run asks no more, and the checks stay careful about apps that only What If knows. The reason is in the result of a check that needed the answer, as the line **What If** or in How to fix. |
| `policy settings not known` | A policy sets something that this pack does not know. The check that shows this line can be evaluated a second time, without that setting. |
| `helper` | A step in the shared code starts. Small functions that run for each policy, user or table row are left out. |
| `graph`, `arm`, `law`, `workspace`, `signin`, `hunting` | A read from Microsoft Graph, Azure Resource Manager, Log Analytics or Microsoft Defender: rows, seconds, retries or the error. `cached`, also in `shared cached`, means the answer came from an earlier read in this run. `Report-01` reads Graph and Log Analytics at the same time, so their lines run through each other. |

The file holds no tokens, and user principal names are replaced by `<upn>`. It can still hold object ids, subscription ids, the names of resource groups and workspaces, the text of filters and queries, and anything an error message or skip reason names, such as a display name. Read it before you share it. When the file cannot be written, the trace stops with a warning and the run goes on.
