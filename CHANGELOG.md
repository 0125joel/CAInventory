# Changelog

All notable changes to the CAInventory native Maester pack (`0125joel.cainventory`, code `CA.Inv`).

## Unreleased

- Add a Theme button (system, light, dark) to the report pages, because Maester does not pass its theme to attached pages.
- Make the pack page easier to scan, clarify connection options and report privacy, and document all pack settings.
- Correct the `Auth-07` no-usage status and test documentation path in the README.

### Added

Six checks that pass or fail on an explicit Microsoft recommendation. They read only the Conditional Access policies, so no new permission is needed. Report-only and disabled policies never count. The pack now has 103 checks.

- `Auth-19` Phishing-resistant MFA enforced for administrators: every one of the 14 roles Microsoft names is targeted by an enabled policy with a phishing-resistant authentication strength on all resources. `config/admin-roles.json` now lists their role template ids. Maps to CIS 5.2.2.5.
- `Foundation-16` MFA for Azure management: an enabled all-users policy requires MFA or an authentication strength for the Windows Azure Service Management API.
- `Foundation-17` MFA for Microsoft Admin Portals: each of the 14 admin roles is covered by an enabled policy that requires MFA or an authentication strength for Microsoft Admin Portals. The Microsoft-managed policy counts only once it is on.
- `Identity-21` MFA for guests and external users: an enabled policy requires MFA, an authentication strength or a block for both B2B collaboration types on all resources.
- `Identity-22` Security info registration protected: an enabled all-users policy protects the Register security information user action with MFA, an authentication strength, a compliant device or a block.
- `Device-12` Unknown device platforms blocked: an enabled all-users block policy includes any platform and excludes the supported ones.
- `helpers/PolicyGrant.ps1`: shared checks for enabled state, MFA without an OR bypass, block, role coverage and application targeting.

### Changed

- `Evidence-09` now passes only when an enabled user risk policy requires remediation or a password change at high user risk and an enabled sign-in risk policy requires MFA, an authentication strength or a block at high sign-in risk, without combining both conditions in one policy. Before, any risk condition passed. Maps to CIS 5.2.2.6 and 5.2.2.7.
- `Condition-07` now passes only when an enabled all-users policy blocks device code flow on all resources. Before, any use of the authentication flows condition passed. Maps to CIS 5.2.2.12 and ATT&CK T1528.
- `Foundation-16` and `Foundation-17` are linked to the mandatory Azure MFA dates in `config/lifecycle-dates.json`.

### Fixed

- `Evidence-02` and the other sign-in checks: send `Prefer: include-unknown-enum-members` so report-only results are no longer returned as `unknownFutureValue` and counted as enforced.
- `Condition-12`: read `networkAccess/settings/conditionalAccess` (`signalingStatus`) instead of the property-less `networkAccess/settings`.
- `Auth-09`: a Microsoft-managed (`default`) registration campaign only counts as all users when it has no include targets.
- `Auth-11` and `Auth-12`: the phishing-resistant method list is now derived from `config/method-strength-map.json` (weight 5), so it also recognizes synced passkeys, the hardware passkey, the Windows Hello passkey and the macOS platform credential.
- `config/method-strength-map.json`: add `builtInStrengths` per method from Microsoft's built-in authentication strength table, add the QR code PIN method, and record sources, verification date and which parts are Microsoft-documented versus this module's judgment.
- `config/ca-policy-known-properties.json`: drop `partialEnablementStrategy` and the v1.0 `description`, which the Graph documentation does not list.

## 0.1.0

First release of the pack for Maester 3.

- Standalone, read-only Conditional Access rollout-readiness tests for Microsoft Entra ID, Microsoft Intune and Azure Log Analytics (`TenantWrites: []`). No earlier CAInventory run or assessment export is needed.
- Checks that use sign-in logs (`Auth-05` to `Auth-07`, `Evidence-04` to `Evidence-06`) read Log Analytics through the Azure connection. The `CA.Inv.LogAnalytics` connector is an optional override.
- MCSB v2 framework mapping in `tests/frameworks/mcsb-v2.json`.
- `MP.CA.Inv.Report-01` adds two pages to the Maester report: Rollout waves and Registration & methods. It ends as `Skipped` and does not count towards the pass rate. Turn the pages off with `CAInventory.AttachReport = false`; the Registration page lists every member user, so treat the report as confidential.
- Validated with `Test-MtPack` (valid, `Low` risk) and end-to-end against one test tenant, including the report pages and measured usage through Log Analytics. Multi-tenant and long-run validation have not been done.

Pre-release builds used code `CAI`. This release uses name `CAInventory`, code `CA.Inv` and a new Guid.

- Test IDs are `MP.CA.Inv.*`, the connector is `CA.Inv.LogAnalytics`, and you run the pack with `Invoke-Maester -Pack CA.Inv`.
- Remove an installed `CAI` build first with `Uninstall-MtPack -Id 0125joel.cainventory`, and rename the `Connections` key in `maester-config.json`.
- Internal helper and test functions use the prefix `CAInv`. The settings `CAInventory.*` and the pack Id are unchanged.

Result statuses: a test that can measure the answer now ends as `Passed` or `Failed`, and a test that did not run ends as `Skipped`.

- No Azure context, `CA.Inv.LogAnalytics` not connected, or no sign-in workspace for measured usage gives `Skipped` instead of `Investigate` (`Auth-05` to `Auth-07`, `Evidence-04` to `Evidence-06`). No Azure context uses Maester's `NotConnectedAzure` reason.
- No emergency accounts configured gives `Skipped` (`Emergency-02` to `Emergency-05`, `Emergency-07` to `Emergency-09`). `Emergency-01` stays the single review signal.
- Nothing observed in the window gives `Passed` (`Condition-09`, `Evidence-03`, `Evidence-08`). No sign-ins at all gives `Skipped`.
- Microsoft defaults count as measured: no Password Rule Settings gives `Passed` (`Auth-16`, `Auth-17`).
- New `Failed` paths: retention shorter than requested or only Graph retention (`Evidence-05`, `Evidence-06`), all-users policy without exclusions (`Foundation-07`, legacy-only policies ignored), administrators without a phishing-resistant method (`Auth-12`), device registration without MFA (`Device-07`), traffic covered only by report-only policies (`Evidence-02`), CA management actions without a protected action (`Identity-13`), PIM activation without MFA, enforced authentication context or justification (`Identity-11`).
- `Identity-11` now checks that an authentication context is backed by an enabled CA policy that requires MFA or an authentication strength.
- Only deleted groups referenced gives `Skipped` (`Identity-06`, `Identity-08`, `Identity-10`, `Auth-10`); `Auth-09` and `Auth-10` no longer review because of deleted groups. Foundation-05 reports the deleted references.
- New setting `CAInventory.ManualConfirmations` (`TestId=yyyy-MM-dd`): a recorded manual review turns `Auth-15`, `Emergency-06` and `Govern-02` into `Passed` for 365 days.
- `Device-11` skips when every app-protection policy targets only platforms other than iOS and Android. `Condition-06` ignores disabled policies.
- Without `CAInventory.TenantId` or a `CA.Inv.LogAnalytics` tenant, ARM reads use the tenant of the Graph connection. Before, `Auth-05` to `Auth-07` and `Evidence-04` to `Evidence-06` skipped as not connected to Azure even when Azure was connected to the same tenant.
- Measured method usage (`Auth-05` to `Auth-07`, Report-01 method matrix) now counts every succeeded authentication step, also in sign-ins that end in an interrupt such as 50097 or 50199. Before, only records with ResultType 0 counted, and those usually say only "Previously satisfied", so every method showed 0 use. A step repeated across one sign-in flow counts once. `Auth-07` is `Skipped` when no method use is observed.
- Log Analytics needs no separate connection: with `Connect-Maester -Service Graph, Azure` the pack gets its Log Analytics token through the Azure connection and uses the one workspace that receives the Entra sign-in logs. The `CA.Inv.LogAnalytics` connector is now an optional override and needs no settings either. The environment variables are `MAESTER_CA_INV_LOGANALYTICS_*` (the README still named the old `MAESTER_CAI_*`).
- `Device-03` skips when no Intune managed devices exist, instead of failing on 0 of 0.
- `Govern-05` no longer fails on `Report-01`, which is not a control and has no catalog entry.

Maester 3 metadata on every test, checked per test against its logic.

- `Product` is where you fix a `Failed` result: the Intune tests (`Device-01` to `Device-06`, `Device-08` to `Device-11`) are now `intune`; the rest stay `entra`. `RelatedProduct` names a second product where the fix depends on it.
- Every test declares `Feature`, `Area`, `ResourceType` and `Tag`. Non-`Info` tests declare `UserImpact` and `ImplementationCost`. 67 tests have a Microsoft Learn `HelpUrl`.
- Tags: the section, the rollout wave (`Wave-Emergency`, `Wave-Admins`, `Wave-Users`) and `Rollout`. The suite adds `CAInventory` and `ConditionalAccess`.
- New strict control mappings: `Identity-12` to `cis-m365:5.3.3` and `Evidence-04` to `cisa-scuba:MS.AAD.4.1`. A control or ATT&CK technique is only mapped when the test decides on the same setting.
- `Govern-05` accepts the products `entra`, `intune`, `azure`, `microsoft-365`, `defender` and `purview`, and fails on a test without product, feature, area or resource type.
