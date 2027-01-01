# Settings flow

This page shows what a run does with each CAInventory setting: what happens when a setting is set, left empty, or set to a value the pack rejects. It describes v0.4.0. The settings themselves are in [configuration](configuration.md) and the [README](../README.md#configuration--settings). Where this page and the code differ, the code wins.

Diamonds are settings or conditions. Boxes are outcomes. Defaults are in the table at the end.

## 1. Tenant, workspace and lookback

```mermaid
flowchart TD
    A(["Invoke-Maester -Pack CA.Inv"]) --> T{"TenantId set?"}
    T -- yes --> TM{"Graph tenant equals TenantId?"}
    TM -- no --> TERR["Graph reads fail: tenant mismatch"]
    TM -- yes --> WS{"WorkspaceId set?"}
    T -- no --> TC{"Connector has a TenantId?"}
    TC -- yes --> WS
    TC -- no --> TG["Tenant is the Graph tenant"] --> WS
    WS -- yes --> LA["Log Analytics workspace used"]
    WS -- no --> WC{"Connector has a WorkspaceId?"}
    WC -- yes --> LA
    WC -- no --> AZ{"Azure connected to the tenant?"}
    AZ -- no --> NOLA["Log Analytics checks Investigate, method matrix Not measured"]
    AZ -- yes --> NW{"Workspaces that receive the sign-in logs and can be read?"}
    NW -- one, or the selected subscription decides --> LA
    NW -- several --> NOLA
    NW -- none that can be read --> NOLA
    NW -- "one cannot be read, and the one in use misses its sign-in logs" --> NOLA
    NW -- none exists --> GR["Evidence-05 and Evidence-06 judge what Entra keeps: 30 days with Entra ID P1, else 7. Evidence-10 Passed, method matrix Not measured"]
    LA --> LB{"LookbackDays between 1 and 90?"}
    LB -- no --> LBERR["Error in the checks that read sign-ins"]
    LB -- yes --> EFF["Effective lookback = lower of LookbackDays and workspace retention"]
```

## 2. Policy impact: where the sign-ins come from

```mermaid
flowchart TD
    A(["Policy impact page"]) --> GO{"ImpactGraphOnly true?"}
    GO -- yes --> G1
    GO -- no --> W{"Workspace selected?"}
    W -- no --> G1["Whole window from Graph, slow in busy tenants"]
    W -- yes --> NI{"Workspace receives non-interactive sign-ins?"}
    NI -- no --> G2["Whole window from Graph, reason shown on the page"]
    NI -- yes --> LA["Log Analytics is the base"]
    LA --> GAP{"Period missing or last two to three hours?"}
    GAP -- yes --> GR["Those periods from Graph, with a margin around each"]
    GAP -- no --> LAOK["Rest of the window from Log Analytics"]
    GR --> ERR{"Graph read failed?"}
    ERR -- yes --> ERRP["Read error on the page, no partial count"]
    ERR -- no --> WIN{"LookbackDays less than ImpactLookbackDays?"}
    LAOK --> WIN
    G1 --> WIN
    G2 --> WIN
    WIN -- yes --> CUT["Interactive window cut to LookbackDays"]
    WIN -- no --> FULL["Full ImpactLookbackDays window"]
    CUT --> RO{"Policy in report-only?"}
    FULL --> RO
    RO -- no --> BR["Blocks compared with ImpactBlockThresholdPercent"]
    RO -- yes --> RS{"Days in report-only at least ReportOnlyMinimumDays?"}
    RS -- no --> SHORT["Too short to judge"]
    RS -- yes --> NOIMP["No impact seen, if nothing blocked or prompted"]
```

A block or prompt in the window always shows first. A policy whose last change is less than 7 days ago is shown as too short, a fixed rule that is not a setting.

## 3. Opt-ins, emergency accounts and manual reviews

```mermaid
flowchart TD
    IS{"IncludeSensitiveMethodDetails true?"} -- no --> A14["Auth-14 lists nothing, opt-in off"]
    IS -- yes --> A14L["Authentication methods read per member user"]
    EM{"EmergencyAccountId or EmergencyAccountUpn set?"} -- no --> EMP{"2 or more enabled, cloud-only users hold a permanent Global Administrator?"}
    EMP -- yes --> E1S["Emergency-01 Investigate: no accounts configured"]
    EMP -- no --> E1F["Emergency-01 Failed: no break-glass accounts"]
    EM -- yes --> EX{"Configured accounts found in the tenant?"}
    EX -- some missing --> EXF["Emergency-01 Failed, missing entries named"]
    EX -- none found --> EXE["Emergency-01 Failed, other checks that read the accounts error"]
    EX -- all found --> EXOK["Accounts used by the Emergency checks"]
    EM -- yes --> COV["The 25 coverage checks, and Condition-16 when it judges coverage, allow these accounts to stay uncovered"]
    EM -- no --> COV0["Uncovered Global Administrator gives Investigate, not judged"]
    MC{"ManualConfirmations has TestId=date, valid?"} -- missing or invalid --> MCH["Check shows the hint to record a review"]
    MC -- older than 365 days, or 90 for Emergency-06 and Emergency-10 --> MCH
    MC -- valid --> MCOK["Review recorded, check passes for the validity period"]
    AF{"AcceptedFindings has TestId|object=date, valid?"} -- invalid --> AFN["Entry ignored, the reason is named in the result"]
    AF -- valid --> AFOK["Object marked as accepted, still listed in the result"]
```

## 4. Target policy set

```mermaid
flowchart TD
    P{"TargetPolicyInclude or TargetPolicyExclude set?"} -- no --> ALL["Every policy judged, as in earlier versions"]
    P -- yes --> R["Set resolved: Exclude wins, empty Include means every policy except Exclude"]
    R --> U{"Entry matches no policy?"}
    U -- yes --> UM["Entry named on the report pages, no error"]
    R --> E{"Any policy left in the set?"}
    E -- no --> SK["Checks that read policies Investigate, Foundation-06 Failed"]
    E -- yes --> RO{"Report-only policy in the set?"}
    RO -- yes --> ON["Counts as On for the design, Foundation-06 still uses the real state"]
    RO -- no --> ANYON{"At least one policy On?"}
    ANYON -- no --> SKOFF["Investigate: every policy Off, no design to judge"]
    ANYON -- yes --> V["Check judges the set"]
    ON --> V
    V --> FD{"Foundation-06: every policy in the set On?"}
    FD -- no --> F6["Foundation-06 Failed"]
    FD -- yes --> F6OK["Foundation-06 passes"]
```

Exceptions: `Foundation-11` counts every policy in the tenant, `Evidence-02` shows real sign-in history, and `Report-01` builds its own view.

## Defaults and effects

| Setting | Default | Empty or unset | Invalid value |
| --- | --- | --- | --- |
| `TenantId` | `""` | Connector, then Graph tenant | Mismatch fails Graph reads |
| `WorkspaceId` | `""` | Connector, then the one workspace Azure finds | Used as given; Log Analytics reads then fail |
| `LookbackDays` | `90` | 90 (30 from Graph, older sign-ins from Log Analytics or Defender) | Outside 1 to 90: error in the checks that read sign-ins |
| `IncludeSensitiveMethodDetails` | `false` | Auth-14 lists nothing | Not true or false: Auth-14 Investigate |
| `EmergencyAccountUpn` / `EmergencyAccountId` | `[]` | Emergency-01 Investigate or Failed (see section 3) | Entry not found: Failed |
| `ManualConfirmations` | `[]` | Hint shown, check not passed | Invalid date: entry ignored |
| `AcceptedFindings` | `[]` | Nothing accepted | Invalid or expired: entry ignored, named in the result |
| `AttachReport` | `true` | Report pages attached; `false` leaves them out | Not true or false: Report-01 Investigate, no pages |
| `TargetPolicyInclude` / `TargetPolicyExclude` | `[]` | Every policy judged | Empty entry: error in the checks that read the set |
| `ImpactLookbackDays` | `14` | 14 | Outside 1 to 30: error on the Policy impact page and in `Condition-09` and `Condition-11` |
| `ImpactBlockThresholdPercent` | `10` | 10 | Outside 0 to 100: error on the Policy impact page |
| `ImpactGraphOnly` | `false` | false | Not true or false: error on the Policy impact page |
| `ReportOnlyMinimumDays` | `14` | 14 | Outside 1 to 30 falls back to 14, with a note |
| `Trace` | `false` | No trace file | Not true or false: warning, no trace file |
