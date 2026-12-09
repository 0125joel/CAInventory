# Configuration

Settings go under `GlobalSettings` in `maester-config.json`. `Install-MtPack -Scope Project` creates that file in the project folder; add `GlobalSettings` next to the `Packs` list it writes, do not replace the file. You can also pass a configuration with `Invoke-Maester -Config`.

## All settings

The settings table is in the [README](https://github.com/0125joel/CAInventory/blob/v0.3.0/README.md#configuration--settings). The checks themselves always measure the tenant as it is; the target set only changes the two report pages.

## Full example

```json
{
  "GlobalSettings": {
    "CAInventory.EmergencyAccountUpn": [ "breakglass1@contoso.onmicrosoft.com", "breakglass2@contoso.onmicrosoft.com" ],
    "CAInventory.ManualConfirmations": [ "MP.CA.Inv.Auth-15=2026-12-06" ],
    "CAInventory.TargetPolicyInclude": [ "NEW-*" ],
    "CAInventory.TargetPolicyExclude": [ "OLD-*" ],
    "CAInventory.WorkspaceId": "11111111-1111-1111-1111-111111111111",
    "CAInventory.ImpactLookbackDays": 14
  }
}
```

## Log Analytics

With `Connect-Maester -Service Graph, Azure`, the pack finds the workspace through the Entra diagnostic settings. It needs read access to the diagnostic settings and the workspace (for example Log Analytics Reader). With several workspaces, the pack uses the one in the subscription selected in Azure (`Connect-AzAccount -Subscription` or `Set-AzContext`), or `CAInventory.WorkspaceId`, which wins. When neither decides, the checks that need Log Analytics end as `Investigate` and the Policy impact page reads Graph.

The optional `CA.Inv.LogAnalytics` connector pins the tenant and workspace. It takes `TenantId` and `WorkspaceId` from, in this order:

1. `Connect-Maester -ServiceSetting @{ 'CA.Inv.LogAnalytics' = @{ TenantId = '...'; WorkspaceId = '...' } }`
2. `Connections.CA.Inv.LogAnalytics` in `maester-config.json`
3. `MAESTER_CA_INV_LOGANALYTICS_TENANTID` and `MAESTER_CA_INV_LOGANALYTICS_WORKSPACEID`
4. `CAInventory.TenantId` and `CAInventory.WorkspaceId`
5. The tenant of the Azure connection and the one workspace that receives the sign-in logs.

Values set in both the connector and `GlobalSettings` must match. The connector renews its token before it expires.

## Running

- `Invoke-Maester -Pack CA.Inv` runs every test of the pack.
- In a run that does not name the pack, such as `-AllPacks`, Maester skips the two long-running tests (`Foundation-04` and `Auth-14`, one Graph call per user) unless you add `-IncludeLongRunning`.
- With `-TestId`, add `MP.CA.Inv.Report-01` to get the report pages.
- `-RedactUserIdentity` leaves the report pages out, because they list users.

## Permissions and licenses

- Graph: the read-only scopes in `maester-pack.json`. `Connect-Maester` requests them.
- Sign-in logs: Microsoft Entra ID P1 and `AuditLog.Read.All`. Without `Policy.Read.All`, Graph leaves the Conditional Access results out of the sign-ins.
- Risky users and service principals: Microsoft Entra ID P2. Without it those checks end as `Investigate` (Forbidden).
- Azure: `Az.Accounts` 2.2.0 or later.
