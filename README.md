# CAInventory Maester Pack (`CA.Inv`)

See what needs attention before you roll out or replace Conditional Access. CAInventory checks Microsoft Entra ID and Intune, optionally with Log Analytics, and puts the results in your Maester report. It only reads.

- **129 checks** on policies, identities, authentication, devices, emergency access, evidence and governance.
- **Three report pages**, added by `MP.CA.Inv.Report-01`: Rollout waves, Registration & methods, and Policy impact.

```powershell
Install-MtPack 0125joel/CAInventory
```

How to connect and run is at the top of the [pack page](https://packs.maester.cloud/p/ca.inv).

## Configuration & Settings

Settings go under `GlobalSettings` in `maester-config.json`. Every name starts with `CAInventory.`

| Setting | Type | Default | Effect |
| --- | --- | --- | --- |
| `EmergencyAccountUpn` | list | `[]` | UPNs of the emergency accounts. Needed for `Emergency-01..10`. The coverage checks also allow these accounts to stay uncovered; without them an uncovered Global Administrator (permanent, or through a group) is not judged: Review required (Investigate). `Identity-11` uses them for its advice. |
| `EmergencyAccountId` | list | `[]` | Object IDs of the emergency accounts, instead of UPNs. |
| `ManualConfirmations` | list | `[]` | `TestId=yyyy-MM-dd` for `Auth-15`, `Condition-17`, `Condition-20`, `Emergency-06`, `Emergency-10` and `Govern-02`. The test passes for 365 days, `Emergency-06` and `Emergency-10` for 90 days. |
| `AcceptedFindings` | list | `[]` | `TestId\|object=yyyy-MM-dd` for `Identity-04` (user id or user principal name), `Auth-18` (federated domain), `Auth-21` (`Sms` or `Voice`), `Identity-28` (app id of your own app), `Identity-29` (object id of the app, managed identity or agent), `Condition-13` (`All users`, or a user or excluded group, id or name), `Device-08` (platform), `Device-13`, `Device-14`, `Device-15` and `Identity-26` (app id), `Foundation-12` (app id or name), `Govern-01` (id or name of an excluded user, group or role) and `Identity-14` (partner tenant id). Valid for 365 days. The result keeps naming what you accepted. One example per type: [configuration](https://github.com/0125joel/CAInventory/blob/main/docs/configuration.md#accepted-findings). |
| `TargetPolicyInclude` | list | `[]` | Policy ids or names, `*` allowed. Only these policies are judged, by the checks and the report pages, and report-only ones count as On. |
| `TargetPolicyExclude` | list | `[]` | All policies except these are judged, and report-only ones count as On. Left out also when On. Wins over Include. |
| `ImpactLookbackDays` | number | `14` | 1 to 30. Days of sign-ins on the Policy impact page, of non-interactive sign-ins in `Condition-09` and `Condition-11`, and of the optional log facts in `Condition-13`, `Condition-15`, `Condition-17`, `Device-13`, `Device-14` and `Evidence-09`. |
| `ImpactBlockThresholdPercent` | number | `10` | 0 to 100. Block rate at which the Policy impact page marks a policy. |
| `ImpactGraphOnly` | true/false | `false` | `true` reads all non-interactive sign-ins from Graph and does not use Log Analytics. Slower in a busy tenant. |
| `ReportOnlyMinimumDays` | number | `14` | 1 to 30. Days in report-only before the Policy impact page shows no impact instead of too short to judge. |
| `WorkspaceId` | text | `""` | Workspace ID (GUID). Only needed when several workspaces receive the Entra sign-in logs and the selected subscription does not decide. Not the resource ID. |
| `TenantId` | text | `""` | Expected tenant. Graph and Azure must both connect to it. |
| `LookbackDays` | number | `90` | 1 to 90. Days of sign-ins and log evidence for the checks. Graph keeps 30 days of sign-ins; older ones come from Log Analytics or Microsoft Defender when they hold them ([details](https://github.com/0125joel/CAInventory/blob/main/docs/configuration.md#sign-ins-older-than-30-days)). `Condition-09` and `Condition-11` use `ImpactLookbackDays` for the non-interactive ones. |
| `IncludeSensitiveMethodDetails` | true/false | `false` | Lets `Auth-14` read each user's methods. The output lists users. |
| `AttachReport` | true/false | `true` | `false` leaves the three report pages out. |
| `Trace` | true/false | `false` | `true` writes a trace file for troubleshooting to `test-results/`: every check and read, with its duration. |

Connector, permissions and run options: [configuration](https://github.com/0125joel/CAInventory/blob/main/docs/configuration.md).

### Emergency accounts

The `Emergency` checks need to know which accounts are your emergency accounts. The 25 coverage checks (`Auth-19`, `Condition-02`, `Condition-03`, `Condition-07`, `Condition-10`, `Condition-13`, `Condition-14`, `Condition-15`, `Condition-17`, `Condition-21`, `Device-07`, `Device-12`, `Device-13`, `Device-14`, `Device-15`, `Device-16`, `Evidence-09`, `Foundation-09`, `Foundation-16`, `Foundation-17`, `Identity-13`, `Identity-21`, `Identity-22`, `Identity-23` and `Identity-26`) use them too, and `Condition-16` when a long or absent timeout is judged by coverage: an emergency account that no policy covers is allowed, and without this setting the result is Investigate when only Global Administrators are uncovered: the check does not judge them. Use UPNs, object IDs, or both; an account listed in both counts once.

```json
{
  "GlobalSettings": {
    "CAInventory.EmergencyAccountUpn": [
      "breakglass1@contoso.onmicrosoft.com",
      "breakglass2@contoso.onmicrosoft.com"
    ],
    "CAInventory.EmergencyAccountId": [
      "9f1c2a6e-3b4d-4e5f-8a7b-1c2d3e4f5a6b",
      "2b7e8c1d-5f6a-4b3c-9d8e-7f6a5b4c3d2e"
    ]
  }
}
```

### Replacing Conditional Access

The new set is usually in report-only next to the old set that is still On. Name both sets, and the checks and the report pages measure the new one. Use display names with `*`, policy ids, or a mix; Exclude wins.

```json
{
  "GlobalSettings": {
    "CAInventory.TargetPolicyInclude": [
      "NEW-*",
      "4c8f2e1a-7b3d-4f6e-a9c2-5d1e8b7f3a60"
    ],
    "CAInventory.TargetPolicyExclude": [
      "OLD-*",
      "e2a9d4c7-1f5b-4e8a-b3c6-9a7d2f1e4b85"
    ]
  }
}
```

With a target set, every check judges only that set and report-only policies in it count as On. The checks judge the design of the set: a check that passes only because of that says `By design, not enforced yet` and names the policies to switch on. `Foundation-06` is **Failed** while a policy in the set is not on. `Foundation-11` and `Evidence-02` still use every policy.

### Log Analytics workspace

With Azure connected, the pack finds the workspace that receives the Entra sign-in logs. When more than one does, select the subscription that holds the one to use:

```powershell
Connect-AzAccount -Tenant '<tenant-id>' -Subscription '<subscription-id>'
```

Or name it by its Workspace ID (a GUID, on the workspace Overview), which wins over the subscription:

```json
{
  "GlobalSettings": {
    "CAInventory.WorkspaceId": "11111111-1111-1111-1111-111111111111"
  }
}
```

Without a workspace the method matrix shows `Not measured`, and the Policy impact page reads the non-interactive sign-ins from Graph, which is slow in a busy tenant.

### Manual reviews

Some checks cannot be read from the tenant. Record the date you reviewed them; the test then passes for 365 days (90 days for `Emergency-06` and `Emergency-10`).

```json
{
  "GlobalSettings": {
    "CAInventory.ManualConfirmations": [
      "MP.CA.Inv.Auth-15=2026-12-06",
      "MP.CA.Inv.Govern-02=2026-12-06"
    ]
  }
}
```

## Report pages

- **Rollout waves**: per wave (emergency accounts, admins, end users), which conditions are met and whether the wave may open.
- **Registration & methods**: every member user with registration status and methods, and observed method use.
- **Policy impact**: per policy, which users it blocked, or would block or prompt in report-only, from interactive and non-interactive sign-ins.

The pages list users. Treat the report as confidential. Details: [report pages](https://github.com/0125joel/CAInventory/blob/main/docs/report-pages.md).

## Test Families & Coverage

| Family | Numbers | Count | Covers | Needs |
| --- | --- | ---: | --- | --- |
| Foundation | `01..17` (no 08) | 16 | Licensing, Security Defaults, policy inventory, exclusions, report-only baseline, MFA for Azure management and admin portals | Graph |
| Identity | `01..30` | 30 | Privileged roles, guests, apps, agents and synchronized accounts with a privileged role, own apps at high risk and outside known networks, PIM, synced, guest and workload accounts, service principals, guest MFA (Require MFA and SMS-free authentication strength), security info registration, device and app requirements for external users, guest session lifetime, protected actions | Graph |
| Auth | `01..21` | 21 | Methods, SMS and voice, strengths, registration campaign and readiness, method use, phishing-resistant admins, administrator SSPR | Graph; Log Analytics for `Auth-05..07`; `IncludeSensitiveMethodDetails` for `Auth-14` |
| Device | `01..16` | 16 | Enrollment, compliance, grace and validity periods, app protection, unknown platforms, managed devices for administrators and users, workstations for administration | Graph, Intune |
| Condition | `01..21` | 21 | Named locations, legacy authentication, device code flow and authentication transfer, client apps, risk, insider risk and session controls, Intune enrollment, sessions and downloads on unmanaged devices, idle session timeout, Remember MFA, MFA trusted IPs and app passwords | Graph, Intune for `Condition-14`; Log Analytics optional for `Condition-09` and `Condition-11` |
| Emergency | `01..10` | 10 | Emergency accounts: count, exclusions, authentication, sign-in activity, alert on a sign-in | Graph, Azure (alert rules) and `EmergencyAccountUpn` or `EmergencyAccountId` |
| Evidence | `01..10` | 10 | Coverage in the sign-in logs, retention, gaps in the logs, diagnostic settings, risk evidence | Graph; Log Analytics for `Evidence-04..06` and `Evidence-10`, optional for `Evidence-01` and `Evidence-02` |
| Govern | `01, 02, 04, 05` | 4 | Change governance, Microsoft lifecycle dates, test metadata | Graph |
| Report | `01` | 1 | The three report pages (not a control) | Graph; Log Analytics for the method matrix and, optionally, Policy impact |

Test IDs are `MP.CA.Inv.<Family>-<number>`, for example `MP.CA.Inv.Auth-05`. What the results mean, filtering and framework mappings: [tests](https://github.com/0125joel/CAInventory/blob/main/docs/tests.md). Something not working: [troubleshooting](https://github.com/0125joel/CAInventory/blob/main/docs/troubleshooting.md).
