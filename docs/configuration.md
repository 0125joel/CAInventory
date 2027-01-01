# Configuration

Settings go under `GlobalSettings` in `maester-config.json`. `Install-MtPack -Scope Project` creates that file in the project folder; add `GlobalSettings` next to the `Packs` list it writes, do not replace the file. You can also pass a configuration with `Invoke-Maester -Config`.

## All settings

The settings table is in the [README](../README.md#configuration--settings). Without a target policy set the checks measure the tenant as it is. With one, they judge only the policies in the set: see [Target policy set](report-pages.md#target-policy-set).

## Full example

Every setting with an example or its default. Copy only the ones you need.

```json
{
  "GlobalSettings": {
    "CAInventory.EmergencyAccountUpn": [ "breakglass1@contoso.onmicrosoft.com", "breakglass2@contoso.onmicrosoft.com" ],
    "CAInventory.EmergencyAccountId": [ "33333333-4444-5555-6666-777777777777" ],
    "CAInventory.ManualConfirmations": [ "MP.CA.Inv.Auth-15=2026-12-06" ],
    "CAInventory.AcceptedFindings": [ "MP.CA.Inv.Device-08|iOS=2026-12-06" ],
    "CAInventory.TargetPolicyInclude": [ "NEW-*" ],
    "CAInventory.TargetPolicyExclude": [ "OLD-*" ],
    "CAInventory.TenantId": "00000000-0000-0000-0000-000000000000",
    "CAInventory.WorkspaceId": "11111111-1111-1111-1111-111111111111",
    "CAInventory.LookbackDays": 90,
    "CAInventory.IncludeSensitiveMethodDetails": false,
    "CAInventory.AttachReport": true,
    "CAInventory.ImpactLookbackDays": 14,
    "CAInventory.ImpactBlockThresholdPercent": 10,
    "CAInventory.ImpactGraphOnly": false,
    "CAInventory.ReportOnlyMinimumDays": 14,
    "CAInventory.Trace": false
  }
}
```

## Accepted findings

`CAInventory.AcceptedFindings` takes `TestId|object=yyyy-MM-dd`, where the object is the one the check names. An accepted object stays in the result and is marked. The date is valid for 365 days. One example per object type:

| Check | Object | Example |
|---|---|---|
| `Identity-04` | user id or user principal name | `"MP.CA.Inv.Identity-04\|svc-backup@contoso.onmicrosoft.com=2026-12-06"` |
| `Auth-18` | federated domain | `"MP.CA.Inv.Auth-18\|fabrikam.com=2026-12-06"` |
| `Auth-21` | `Sms` or `Voice`, for example with a telephony provider that you need by regulation | `"MP.CA.Inv.Auth-21\|Sms=2026-12-06"` |
| `Identity-28` | app id of your own app that may sign in from any network | `"MP.CA.Inv.Identity-28\|44444444-5555-6666-7777-888888888888=2026-12-06"` |
| `Identity-29` | object id of the app, managed identity or agent (enterprise application) | `"MP.CA.Inv.Identity-29\|33333333-4444-5555-6666-777777777777=2026-12-06"` |
| `Condition-13` | `All users`, or one user (id or user principal name) or excluded group (id or display name) | `"MP.CA.Inv.Condition-13\|All users=2026-12-06"` |
| `Device-08` | platform: `Windows`, `iOS`, `macOS`, `Android Enterprise` or `Android` | `"MP.CA.Inv.Device-08\|iOS=2026-12-06"` |
| `Device-13` (also `Device-14`, `Device-15`, `Identity-26`) | app id of an excluded app, as the policy has it | `"MP.CA.Inv.Device-13\|11111111-2222-3333-4444-555555555555=2026-12-06"` |
| `Foundation-12` | app id or display name | `"MP.CA.Inv.Foundation-12\|11111111-2222-3333-4444-555555555555=2026-12-06"` |
| `Govern-01` | user, group or role, id or display name | `"MP.CA.Inv.Govern-01\|Pilot users=2026-12-06"` |
| `Identity-14` | partner tenant id | `"MP.CA.Inv.Identity-14\|22222222-3333-4444-5555-666666666666=2026-12-06"` |

## Report-only minimum

`CAInventory.ReportOnlyMinimumDays` (whole days, default `14`, range 1 to 30) sets how long a policy must be in report-only before the Policy impact page can show it as **No impact seen**. A report-only policy without blocks, prompts or unknown results that has been in report-only for fewer days shows as `Report-only for 5 of 14 days: too short to judge`; one whose start could not be determined shows as `Report-only start could not be determined: too short to judge`. Statuses for blocks, prompts, user actions, app protection and workload identities stay as they are, and On and Off policies are not affected. A value that is not a whole number from 1 to 30 falls back to `14`, and the page says so.

## Policy impact from Graph only

`CAInventory.ImpactGraphOnly` (`true` or `false`, default `false`) reads all non-interactive sign-ins of the Policy impact window from Graph and does not use Log Analytics. Use it when every sign-in must count, for example just before a policy goes On; in a busy tenant it can take more than an hour. A value that is not `true` or `false` makes the Policy impact page show an error.

## Trace

`CAInventory.Trace` (`true` or `false`, default `false`) writes a trace file for troubleshooting. See [Troubleshooting](troubleshooting.md#trace-a-run).

## Log Analytics

With `Connect-Maester -Service Graph, Azure`, the pack finds the workspace through the Entra diagnostic settings. It needs read access to the diagnostic settings and the workspace (for example Log Analytics Reader). `Emergency-10` also reads the alert rules, with Reader on the subscription of the workspace. A workspace that was deleted or that this account cannot read does not count, as long as another one gets the same sign-in logs. With several workspaces that can be read, the pack uses the one in the subscription selected in Azure (`Connect-AzAccount -Subscription` or `Set-AzContext`), or `CAInventory.WorkspaceId`, which wins. When neither decides, the checks that need Log Analytics end as Review required and the Policy impact page reads Graph.

`Condition-13`, `Condition-15`, `Device-13` and `Device-14` add an optional fact from the `SigninLogs` table, and `Condition-17` and `Evidence-09` one from the `CloudAppEvents` table, over `CAInventory.ImpactLookbackDays` days. Without a workspace or the table the fact is left out and the result is the same.

The optional `CA.Inv.LogAnalytics` connector pins the tenant and workspace. It takes `TenantId` and `WorkspaceId` from, in this order:

1. `Connect-Maester -ServiceSetting @{ 'CA.Inv.LogAnalytics' = @{ TenantId = '...'; WorkspaceId = '...' } }`
2. `Connections.CA.Inv.LogAnalytics` in `maester-config.json`
3. `MAESTER_CA_INV_LOGANALYTICS_TENANTID` and `MAESTER_CA_INV_LOGANALYTICS_WORKSPACEID`
4. `CAInventory.TenantId` and `CAInventory.WorkspaceId`
5. The tenant of the Azure connection and the one workspace that receives the sign-in logs.

Values set in both the connector and `GlobalSettings` must match. The connector renews its token before it expires.

## Sign-ins older than 30 days

Graph keeps sign-ins for 30 days. `Condition-09`, `Condition-11`, `Evidence-01` and `Evidence-02` judge the interactive sign-ins of the last `CAInventory.LookbackDays` days, 90 by default. Each day comes from one source:

1. The last 30 days: Graph.
2. Older days: the `SigninLogs` table of the workspace, for the days it holds.
3. Days the workspace does not hold or does not answer for: Microsoft Defender advanced hunting, with the permission `ThreatHunting.Read.All`. How far Defender goes back depends on the license; the pack asks it.

A day that neither holds is named under **Not assessed** in the result, with the reason. That goes for the days before the log started, a day without any sign-in, interactive or not, and a day on which the workspace reported a stop. It never changes the result, and is never taken as a day without sign-ins. To judge only the days that Graph holds, set `CAInventory.LookbackDays` to 30.

**Not proven:** a log with a sign-in on the first day of the window counts as holding that whole day. Sign-ins that a transformation of the table filters out are not seen. A day with only non-interactive sign-ins counts as a quiet day. When only the export of `SignInLogs` was off that day, the pack sees it only when Defender holds interactive sign-ins for it. A stop that the workspace did not report is seen only when the day has no sign-in at all. The result says so when the workspace keeps its own messages (table `Operation`) for a shorter time than the sign-ins.

## Running

- `Invoke-Maester -Pack CA.Inv` runs every test of the pack.
- In a run that does not name the pack, such as `-AllPacks`, Maester skips the two long-running tests (`Foundation-04` and `Auth-14`, one Graph call per user) unless you add `-IncludeLongRunning`.
- With `-TestId`, add `MP.CA.Inv.Report-01` to get the report pages.
- `-RedactUserIdentity` leaves the report pages out, because they list users.

## Permissions and licenses

- Graph: the read-only scopes in `maester-pack.json`. `Connect-Maester` requests a fixed list for Maester's own tests, which covers most of them but not all. See [Connect with every permission](#connect-with-every-permission).
- Conditional Access policy plans (preview): the pack reads their rules next to the policies (`identity/conditionalAccess/plans`, `Policy.Read.All`). See [Policy plans](test-sources.md#policy-plans). In a target set, `Plan > *` selects every rule of one plan.
- What If of Conditional Access (`identity/conditionalAccess/evaluate`): the pack asks it which apps a policy is for, when a group of apps such as Office 365 or an application filter decides. It is a simulation for one user and one app, and changes nothing. `Policy.Read.All` is enough. See [Which apps a policy is for](test-sources.md#which-apps-a-policy-is-for).
- Optional, for a faster Policy impact page and for [sign-ins older than 30 days](#sign-ins-older-than-30-days): `ThreatHunting.Read.All`, with Microsoft Entra ID P2 and a role that may hunt, such as Security Reader. `Connect-Maester` requests this permission too. Hunting goes through Microsoft Graph, so there is no separate Defender connection. Without the permission, the license or the role, the page reads the same sign-ins from Graph, and older sign-ins come only from the workspace. It uses the beta address `security/getRunHuntingQuery`, which only reads.
- Sign-in logs: Microsoft Entra ID P1 and `AuditLog.Read.All`. Without `Policy.Read.All`, Graph leaves the Conditional Access results out of the sign-ins.
- Risk-based policies (`Evidence-09`): Microsoft Entra ID P2. Without it the check ends as `Skipped`.
- Risky users and service principals: Microsoft Entra ID P2. Without it `Evidence-07` ends as `Skipped`. `Identity-18`, `Identity-27` and `Identity-28` need Microsoft Entra Workload ID Premium and are also `Skipped` without it.
- Insider risk (`Condition-21`): Microsoft Entra ID P2 and Microsoft Purview Insider Risk Management. Without them the check ends as `Skipped`.
- Azure: `Az.Accounts` 2.2.0 or later.

### Connect with every permission

After `Connect-Maester`, these checks can miss a permission. They then end as `Investigate`, or name what they could not read:

| Permission | Checks |
|---|---|
| `Agreement.Read.All` | `Foundation-15` |
| `Domain-InternalFederation.Read.All` | `Auth-18` |
| `Domain.Read.All` | `Identity-15` |
| `IdentityProvider.Read.All` | `Identity-15` |
| `IdentityRiskyServicePrincipal.Read.All` | `Identity-18` |
| `IdentityRiskyUser.Read.All` | `Evidence-07` |
| `UserAuthMethod-Passkey.Read.All` | `Auth-11`, `Auth-12`, `Emergency-07` |

To request every permission of the pack, connect to Graph with the list of the installed pack:

```powershell
$pack = Get-MtPack | Where-Object Id -eq '0125joel.cainventory'
$scopes = (Get-Content (Join-Path $pack.Path 'maester-pack.json') -Raw | ConvertFrom-Json).Uses.GraphScopes
Connect-MgGraph -Scopes $scopes
```

An administrator may have to consent. For the Azure and Log Analytics checks, run `Connect-Maester -Service Azure` after it. Leave `Graph` out there, because that would sign in again with the shorter list.
