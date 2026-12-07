# CAInventory Maester Pack (`CA.Inv`)

See what needs attention **before rolling out Conditional Access**. CAInventory checks Microsoft Entra ID and Intune, with optional Azure Log Analytics evidence, and puts the results in your Maester report.

The pack is read-only and runs directly in [Maester 3](https://maester.dev/). It does not need a previous CAInventory run or an assessment export.

- **Checks:** 103 checks covering policies, identities, authentication, devices, emergency access, evidence and governance.
- **Rollout waves:** readiness and gaps for emergency accounts, admins and end users.
- **Registration & methods:** user registration and authentication methods, with observed usage when Log Analytics is available.

The two pages are attached by a separate report test (`MP.CA.Inv.Report-01`); it is not a security control.

> **Status & validation scope:** Validated locally (`Test-MtPack` valid / `Low` risk) and end-to-end in five tenants: a test tenant, where the new and changed checks were cross-checked against independent Graph reads, a tenant with only report-only policies, and three production tenants. This includes the report pages and measured usage through Log Analytics. Long-run validation has not yet been performed. Do not treat results as a complete readiness or compliance assessment.

---

## Quickstart

### Prerequisites

- **PowerShell 7+** and **Maester `>= 3.0.0`** (`Install-Module Maester -MinimumVersion 3.0.0`)
  - If Maester 2.x is also installed side-by-side, remove it (`Uninstall-Module Maester -MaximumVersion 2.99.99 -AllVersions`) so PowerShell does not load 2.x commands.
- **Microsoft Graph** permissions: read-only scopes declared in `maester-pack.json` (requested automatically by `Connect-Maester`).
- **Azure / Log Analytics** *(optional, required for `Auth-05..07` and `Evidence-04..06`)*:
  - `Az.Accounts >= 2.2.0` (the release that introduced `Get-AzAccessToken`) via the built-in `Azure` service (`Connect-Maester -Service Azure` / `Connect-AzAccount`). `Az.Accounts` is intentionally not declared in `Uses.Modules`.
  - Read access to the Log Analytics workspace (e.g. *Log Analytics Reader*) and Entra diagnostic settings.

### 1. Install the pack

Install the published pack from GitHub:

```powershell
Install-MtPack 0125joel/CAInventory
```

Or, from a local checkout:

```powershell
Install-MtPack -Source . -Scope User
```

Use `-Scope Project` to install into the current project directory instead of your user profile.

Installed an earlier build with code `CAI`? The pack has a new Guid since the rename, so remove the old one first with `Uninstall-MtPack -Id 0125joel.cainventory`, and rename `CAI.LogAnalytics` to `CA.Inv.LogAnalytics` under `Connections` in your `maester-config.json`.

### 2. Connect

**Graph-only run** (the Azure/Log Analytics tests end as `Skipped`):

```powershell
Connect-Maester -Service Graph -TenantId '<tenant-guid>'
```

**Full run including Azure & Log Analytics** (all tests):

```powershell
Connect-Maester -Service Graph, Azure -TenantId '<tenant-guid>'
```

With Azure connected, the pack reads Log Analytics through that connection and finds the workspace that receives the Entra sign-in logs (`SignInLogs` and `NonInteractiveUserSignInLogs`) via the Entra diagnostic settings. The account needs read access to that workspace (for example Log Analytics Reader). When several workspaces receive sign-in logs, pin one using the setting `CAInventory.WorkspaceId` (refer to the settings table) or with the optional connector:

```powershell
Connect-Maester -Service Graph, Azure, CA.Inv.LogAnalytics -TenantId '<tenant-guid>' `
    -ServiceSetting @{ 'CA.Inv.LogAnalytics' = @{ WorkspaceId = '<workspace-customer-guid>' } }
```

### 3. Run the tests

```powershell
# Run only the CAInventory pack
Invoke-Maester -Pack CA.Inv -SkipBuiltIn

# Run alongside built-in Maester tests
Invoke-Maester -Pack CA.Inv

# Run with an explicit configuration object or file
Invoke-Maester -Pack CA.Inv -SkipBuiltIn -Config (Get-Content ./maester-config.json -Raw | ConvertFrom-Json -AsHashtable)

# Run a single family or specific test IDs
Invoke-Maester -Pack CA.Inv -SkipBuiltIn -TestId 'MP.CA.Inv.Emergency-*'
Invoke-Maester -Pack CA.Inv -SkipBuiltIn -TestId @('MP.CA.Inv.Auth-05', 'MP.CA.Inv.Auth-06', 'MP.CA.Inv.Auth-07')
```

`MP.CA.Inv.Report-01` is a long-running test. A named pack (`-Pack CA.Inv`) runs it; with `-TestId` you must name it explicitly.

### Report pages in the Maester report

`MP.CA.Inv.Report-01` attaches two pages to the Maester report. They appear in the CAInventory pack menu under **Reports**, and as buttons on the `MP.CA.Inv.Report-01` result. They are on by default and require Maester 3.0 (stable); no preview is needed.

> **Privacy warning:** The **Registration & methods** page lists every member user with UPN, admin status, registered methods and last sign-in. It also lists admins without a phishing-resistant method. The Maester report is a shareable file, so treat it as confidential.

- **Rollout waves**: per wave (Emergency accounts, Admins, End users) and per policy type, the conditions, their status (`Ready`, `Gap`, `Review required`, `Not assessed`) and whether the wave may open. Each check shows its `MP.CA.Inv` test and the Maester outcome.
  - `Emergency-06` (manual procedure) needs manual confirmation and does not block a wave on its own.
  - For the conditions about phishing-resistant admins and MFA registration, the user list decides the status. One unregistered end user therefore does not hold back the admin wave.
- **Registration & methods**: every member user with admin status, MFA registration, phishing-resistant method, method minimum, strongest and preferred method, last successful sign-in and registered methods. The page has filters, sorting and CSV export. It also shows the method matrix with observed sign-ins from Log Analytics. Without Log Analytics (no Azure connection or no sign-in workspace) that matrix shows `Not measured`, never `0`.
- **Last sign-in** needs Microsoft Entra ID P1 and `AuditLog.Read.All`. Without them the column shows `Unknown`.
- **Theme**: the pages follow the system light or dark setting. Maester 3.0 does not pass its own theme to attached pages, so a theme chosen manually inside Maester is not followed. Use the **Theme** button on the page to switch between system, light and dark.
- **Runtime**: `Report-01` evaluates the 22 checks the waves depend on again, using the same functions as their own rows, within one read cache. This includes the long-running `Auth-07` and `Device-11`, so the run takes longer.

To turn the pages off, set `CAInventory.AttachReport` to `false` in `GlobalSettings`:

```json
{
  "GlobalSettings": {
    "CAInventory.AttachReport": false
  }
}
```

**Partial runs:** with `-TestId` and without `MP.CA.Inv.Report-01`, no pages are produced. Add the ID to get them:

```powershell
Invoke-Maester -Pack CA.Inv -SkipBuiltIn -TestId @('MP.CA.Inv.Emergency-*', 'MP.CA.Inv.Report-01')
```

**Redaction:** with `-RedactUserIdentity`, Maester leaves both pages out.

---

## Configuration & Settings

All pack settings are declared in `maester-pack.json` and configured under `GlobalSettings` in `maester-config.json` (or passed via `-Config`):

| Setting | Type | Default | Description |
| --- | --- | --- | --- |
| `CAInventory.TenantId` | `string` | `""` | Expected Entra tenant GUID. Optional for Graph-only tests; when set (here or via `CA.Inv.LogAnalytics`), both Graph and Azure contexts must match it. When not set, Azure tests use the tenant of the Graph connection. |
| `CAInventory.WorkspaceId` | `string` | `""` | Log Analytics workspace **customer ID (GUID)** — not the ARM resource ID. Also selects the diagnostic workspace for log-window checks. |
| `CAInventory.LookbackDays` | `int` | `90` | Requested lookback window in days for sign-in and method-usage checks. Effective window may be shorter if workspace/table retention is shorter. |
| `CAInventory.IncludeSensitiveMethodDetails` | `bool` | `false` | Opt-in to read individual user authentication methods (`Auth-14`). Output contains user identifiers and must be treated as sensitive. |
| `CAInventory.EmergencyAccountId` | `string[]` | `[]` | Confirmed emergency-access (break-glass) user object IDs for `Emergency-01..09`. |
| `CAInventory.EmergencyAccountUpn` | `string[]` | `[]` | Confirmed emergency-access user principal names for `Emergency-01..09`. |
| `CAInventory.ManualConfirmations` | `string[]` | `[]` | Completed manual reviews as `TestId=yyyy-MM-dd`, for `Auth-15`, `Emergency-06` and `Govern-02`. A confirmation turns the test `Passed` for 365 days; without one, or after it expires, the test stays `Investigate`. The pack does not verify the content. |
| `CAInventory.AttachReport` | `bool` | `true` | Attach the Rollout waves and Registration & methods pages to the Maester report (`MP.CA.Inv.Report-01`). Set to `false` to turn them off. |

### Example `maester-config.json`

```json
{
  "GlobalSettings": {
    "CAInventory.TenantId": "00000000-0000-0000-0000-000000000000",
    "CAInventory.WorkspaceId": "11111111-1111-1111-1111-111111111111",
    "CAInventory.LookbackDays": 90,
    "CAInventory.IncludeSensitiveMethodDetails": false,
    "CAInventory.ManualConfirmations": [
      "MP.CA.Inv.Auth-15=2026-12-06"
    ],
    "CAInventory.EmergencyAccountUpn": [
      "breakglass1@contoso.onmicrosoft.com",
      "breakglass2@contoso.onmicrosoft.com"
    ]
  },
  "Connections": {
    "CA.Inv.LogAnalytics": {
      "TenantId": "00000000-0000-0000-0000-000000000000",
      "WorkspaceId": "11111111-1111-1111-1111-111111111111"
    }
  }
}
```

### `CA.Inv.LogAnalytics` connector configuration precedence

Log Analytics works through the Azure connection. The optional `CA.Inv.LogAnalytics` connector (commercial Azure only, `api.loganalytics.io`) only pins the tenant and workspace, and accepts `TenantId` and `WorkspaceId` from:

1. `-ServiceSetting @{ 'CA.Inv.LogAnalytics' = @{ TenantId = '...'; WorkspaceId = '...' } }`
2. `Connections.CA.Inv.LogAnalytics` in `maester-config.json`
3. Environment variables `MAESTER_CA_INV_LOGANALYTICS_TENANTID` and `MAESTER_CA_INV_LOGANALYTICS_WORKSPACEID`
4. `GlobalSettings` (`CAInventory.TenantId` and `CAInventory.WorkspaceId`)
5. Otherwise: the tenant of the Azure connection, and the one workspace that receives the Entra sign-in logs. Several such workspaces is an error that names them.

When values are provided in both the connector and `GlobalSettings`, they must match. The connector declares a `Renew` handler (`Update-CAInvLogAnalyticsToken`) to refresh tokens before expiry (invoked once during validation; Az returned the cached token, so an end-to-end expired-token refresh is not yet independently proven).

Without the connector, the pack uses the Azure connection with `CAInventory.WorkspaceId` or, when that is empty, the discovered workspace. It renews that token itself.

---

## Test Families & Coverage

| Family | Test IDs | Count | Focus | Optional prerequisites |
| --- | --- | ---: | --- | --- |
| **Foundation** | `MP.CA.Inv.Foundation-01`..`17` *(excl. 08)* | 16 | Licensing, Security Defaults, CA policy inventory, exclusions, report-only baseline, MFA for Azure management and admin portals | Graph |
| **Identity** | `MP.CA.Inv.Identity-01`..`22` | 22 | Privileged roles, PIM activation, synced/guest/workload accounts, service principals, guest MFA, security info registration | Graph |
| **Auth** | `MP.CA.Inv.Auth-01`..`19` | 19 | Auth methods migration, strengths, registration campaign/readiness, method usage matrix, phishing-resistant MFA for admins | Graph; Azure (Log Analytics through the Azure connection) for `Auth-05..07`; `IncludeSensitiveMethodDetails` for `Auth-14` |
| **Device** | `MP.CA.Inv.Device-01`..`12` | 12 | Intune enrollment, compliance policies, grace/validity windows, MAM / App Protection, unknown platforms blocked | Graph (Intune license/scopes) |
| **Condition** | `MP.CA.Inv.Condition-01`..`12` | 12 | Named locations, legacy auth, device code flow block, client apps, risk & session controls | Graph |
| **Emergency** | `MP.CA.Inv.Emergency-01`..`09` | 9 | Break-glass account count, exclusions, MFA/phishing-resistant auth, recent sign-in activity | Graph + `EmergencyAccountId` or `EmergencyAccountUpn` |
| **Evidence** | `MP.CA.Inv.Evidence-01`..`09` | 9 | CA evaluation coverage, sign-in log retention, diagnostic settings, risk policy evidence | Graph; Azure (Log Analytics through the Azure connection) for `Evidence-04..06` |
| **Govern** | `MP.CA.Inv.Govern-01`, `02`, `04`, `05` | 4 | Policy change governance, lifecycle/deprecation dates, review hygiene | Graph |
| **Report** *(not a control)* | `MP.CA.Inv.Report-01` | 1 | Rollout waves and Registration & methods pages in the Maester report | Graph; LongRunning. Method matrix needs Log Analytics (Azure) |

Each test ships with a matching `.md` file (`tests/Test.MP.CA.Inv.<ID>.md`) explaining what is measured, why it matters, and how to remediate.

### Test metadata and filtering

Every test declares the Maester 3 metadata, so the report can filter and group it:

- **Product** is where you fix a `Failed` result. That is `entra` for most tests and `intune` for the compliance, enrollment, connector and app protection tests (`Device-01` to `Device-06`, `Device-08` to `Device-11`). `Device-07` is fixed in Entra device settings and `Device-12` in Conditional Access, so both are `entra`. `RelatedProduct` names a second product the fix depends on, for example `azure` for the Log Analytics workspace.
- **Feature**, **Area** and **ResourceType** come from Maester's taxonomy. **UserImpact** and **ImplementationCost** describe the recommended fix; `Info` tests have none.
- **Tag** holds the section (`Foundation`, `Identity`, `Auth`, `Device`, `Condition`, `Evidence`, `Emergency`, `Govern`, `Report`), the rollout wave (`Wave-Emergency`, `Wave-Admins`, `Wave-Users`), and `Rollout` for every check in `config/rollout-waves.json`. The suite adds `CAInventory` and `ConditionalAccess`.
- **HelpUrl** is the Microsoft Learn page of the check, where one exists.

```powershell
# Only the rollout conditions of the emergency wave
Invoke-Maester -Pack CA.Inv -SkipBuiltIn -Tag 'Wave-Emergency'

# Only what you fix in Intune
Invoke-Maester -Pack CA.Inv -SkipBuiltIn -Product intune

# Only Conditional Access policy checks
Invoke-Maester -Pack CA.Inv -SkipBuiltIn -Feature conditional-access
```

`Govern-05` fails when a test declares no product, feature, area or resource type.

### Frameworks & MITRE ATT&CK Coverage

- Tests may reference **CIS Microsoft 365 Foundations Benchmark v7.0.0**, **CISA SCuBA**, **NIST SP 800-53 Rev. 5**, or **Microsoft Cloud Security Benchmark v2 (preview)** controls. The `mcsb-v2` framework is declared in `tests/suite.json` and defined in `tests/frameworks/mcsb-v2.json`.
- A control reference identifies relevant test evidence, not proof that the entire control is satisfied. Maester also expands framework-level related controls, including Microsoft's MCSB-to-NIST crosswalk; those references do not imply that each individual test assesses every related NIST control.
- MITRE ATT&CK references identify relevant adversary techniques, not evidence that an attack occurred. Tests without an established technique use `Mitre='None'`.

Mappings follow [Maester's attribute rubric](https://maester.dev/docs/writing-tests/attribute-rubric): a passing result must provide evidence for at least part of the referenced requirement, and an ATT&CK technique must be addressed by the check. For example, `Condition-10` checks an enabled block for at least one legacy client type, not every client and application; `Foundation-09` does not evaluate exclusions; `Condition-07` checks one enabled all-users block of device code flow, not its exclusions or other conditions. None of these results proves full benchmark coverage. `Auth-03` supports the [MCSB IM-6](https://learn.microsoft.com/security/benchmark/azure/mcsb-v2-identity-management#im-6) bootstrap step, but TAP is not itself phishing-resistant.

---

## How Results Map & Key Semantics

- **Passed** — The measured condition is satisfied with no uncertainty in the collected data.
- **Failed** — A concrete gap or misconfiguration was observed.
- **Investigate** — Manual review is required, or input data was incomplete/ambiguous (the pack fails closed rather than silently passing).
- **Skipped** — The test did not run: a required license, opt-in setting (e.g. `EmergencyAccountUpn` or `IncludeSensitiveMethodDetails`) or optional connector is not configured (no Azure context gives Maester's `NotConnectedAzure` reason), or there was nothing to assess, such as no sign-ins or only deleted groups.

Important design and measurement caveats:

- **Method matrix (`Auth-05`, `Auth-06`, `Auth-07`)**: Maps Graph `methodsRegistered` and `userPreferredMethodForSecondaryAuthentication` values explicitly via `config/policy-method-mode-map.json`. A missing preferred-method field is kept distinct from an empty value (`Auth-05` investigates when users lack the field). Known non-method sign-in values (mapped to `""` in `config/kql-auth-method-map.json`, such as `"Previously satisfied"`) are ignored; unknown values or unmatched usage trigger `Investigate`. If no method use is observed and no mappings need review, `Auth-07` is `Skipped` rather than vacuously passing.
- **Registration readiness (`Auth-12` et al.)**: Investigates unresolved role assignments and accounts for group and agent principals.
- **App Protection coverage (`Device-11`)**: Follows CAInventory semantics — report-only policies count, disabled policies are skipped, deleted groups are treated as empty, and uncovered users who may be excluded by `GuestsOrExternalUsers` are reported as `Investigate` rather than a hard failure. Assignment filters on app protection policies are not evaluated.
- **Log window & retention (`Evidence-04..06`)**: Uses the `SigninLogs` table's configured total retention (or the workspace default when the table inherits it) fails when the retention is shorter than requested or no diagnostic workspace streams sign-in logs, and investigates when the table or workspace cannot be read. Configured retention and diagnostics do not prove complete log collection or that archived data is directly queryable.
- **Emergency accounts (`Emergency-01..09`)**: Require `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. `Emergency-05` treats accounts without `signInActivity` as never signed in and parses timestamps culture-independently in UTC.
- **Lifecycle catalog (`Govern-04`)**: Surfaces elapsed and upcoming Microsoft Entra lifecycle dates for review; unlike the CAInventory collector, it does not evaluate each related check's tenant-specific applicability.

---

## Troubleshooting

| Symptom | Likely cause & fix |
| --- | --- |
| `'CA.Inv.LogAnalytics' is not a service Maester knows` | Install the pack first (`Install-MtPack -Source . -Scope User`) before calling `Connect-Maester -Service CA.Inv.LogAnalytics`. (The connector is optional; `-Service Graph, Azure` is enough.) |
| `Maester 2.3.0 is also installed` warning | Remove older 2.x versions with `Uninstall-Module Maester -MaximumVersion 2.99.99 -AllVersions` and restart PowerShell. |
| `Emergency-02..09` are `Skipped` and `Emergency-01` asks for review | Configure `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn` in `GlobalSettings`. |
| No report pages in the Maester report | Run with `-Pack CA.Inv`, or add `MP.CA.Inv.Report-01` to `-TestId`. Pages are omitted with `-RedactUserIdentity` and when `CAInventory.AttachReport` is `false`. |
| Tenant mismatch error on Azure/Log Analytics tests | Ensure `Connect-Maester -Service Graph` and `-Service Azure` are connected to the same tenant as `CAInventory.TenantId` / `CA.Inv.LogAnalytics`, or to the same tenant as each other when neither is set. |
| `Evidence-04..06` or `Auth-05..07` fail to find workspace | Verify `CAInventory.WorkspaceId` is the workspace **customer GUID** (from Workspace Overview → *Workspace ID*), not the `/subscriptions/...` ARM resource ID. |

---

## Pack Layout & Local Validation

```text
./
├── maester-pack.json            # Pack manifest, scopes, connector & settings schema
├── README.md                    # This guide
├── config/                      # Static method, strength, KQL and lifecycle maps
├── connector/                   # Optional CA.Inv.LogAnalytics Maester connector (workspace override)
├── helpers/                     # Shared Graph, ARM, KQL and evaluation helpers, plus RolloutEngine.ps1, ReportData.ps1 and ReportBuilder.ps1 for the report pages
└── tests/                       # Test.MP.CA.Inv.*.ps1 files + matching .md docs
    ├── suite.json               # Suite manifest declaring the mcsb-v2 framework
    └── frameworks/
        └── mcsb-v2.json         # Microsoft Cloud Security Benchmark v2 controls + NIST mappings
```

To validate the pack locally:

```powershell
Import-Module Maester -MinimumVersion 3.0.0 -Force
Test-MtPack -Path .
```
