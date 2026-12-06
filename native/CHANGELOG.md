# Changelog

All notable changes to the CAInventory native Maester pack (`0125joel.cainventory`, code `CAI`).

## 0.1.0

First release of the pack for Maester 3.

- 97 standalone, read-only Conditional Access rollout-readiness tests for Microsoft Entra ID, Microsoft Intune and Azure Log Analytics (`TenantWrites: []`). No earlier CAInventory run or assessment export is needed.
- Optional `CAI.LogAnalytics` connector for the checks that use sign-in logs (`Auth-05` to `Auth-07`, `Evidence-04` to `Evidence-06`).
- MCSB v2 framework mapping in `tests/frameworks/mcsb-v2.json`.
- `MP.CAI.Report-01` adds two pages to the Maester report: Rollout waves and Registration & methods. It ends as `Skipped` and does not count towards the pass rate. Turn the pages off with `CAInventory.AttachReport = false`; the Registration page lists every member user, so treat the report as confidential.
- Validated with `Test-MtPack` (valid, `Low` risk) and against one test tenant. Multi-tenant and long-run validation have not been done.
