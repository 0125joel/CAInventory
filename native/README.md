# Native Maester rewrite: work in progress

This directory is an incomplete rewrite, not a validated or releasable pack.
It does not require a CAInventory run or an exported assessment. The existing
adapter prototype elsewhere in this branch is separate.

Validation so far: parser, 57 Pester tests and `Test-MtPack` pass locally. All 97
tests were run once against one test tenant and each outcome was compared with
tenant data; this is not a multi-tenant or long-run validation.

Registration readiness investigates unresolved role assignments and accepts
group and agent principals. Govern-04 validates the lifecycle catalog and
surfaces elapsed/upcoming dates for review; unlike the CAInventory collector,
it does not evaluate each related check's tenant-specific applicability.
A missing preferred-method field is kept apart from an empty one: Auth-05 investigates
when users lack the field or when observed usage has no policy row (Auth-07 likewise
for unmatched usage). Known non-method sign-in values (an empty entry in
`kql-auth-method-map.json`, such as "Previously satisfied") are ignored, as in
CAInventory; values that are not in the map make the usage axis uncertain.
Device-11 follows CAInventory: report-only policies count, only disabled ones
are skipped, and groups that no longer exist are treated as empty. Users left
uncovered who the `GuestsOrExternalUsers` exclusion may remove are reported as
uncertain rather than as a gap. Assignment filters on app protection policies
are not evaluated, in this check or in CAInventory.
Emergency-* tests need `CAInventory.EmergencyAccountId` or `...Upn`; they were measured
with one non-break-glass test account (so Emergency-01, 03, 07 and 08 fail as expected).
Emergency-05 treats an account without `signInActivity` as never signed in, as the source does.
Do not treat results as a complete readiness or compliance assessment.

The Log Analytics connector is opt-in and currently supports commercial Azure
only. `CAInventory.WorkspaceId` is the workspace customer GUID, not its ARM
resource ID; it also selects a diagnostic workspace for the log-window checks.
Those checks require Azure access, use the SigninLogs table's configured total
retention or the workspace default when the table inherits it, and investigate
when the table or workspace cannot be read. Total retention and configured
diagnostics do not prove complete log collection or that archived data is
directly queryable. Individual authentication-method reads require the
separate `CAInventory.IncludeSensitiveMethodDetails` opt-in; resulting
inventory contains user identifiers and must be treated as sensitive.

## Requirements and settings

- Microsoft Graph connection with the scopes in `maester-pack.json`.
- `Az.Accounts` 2.2.0 or newer (the release that introduced `Get-AzAccessToken`) and
  `Connect-AzAccount` / `Connect-Maester -Service Azure` to the same tenant, for ARM
  and Log Analytics reads. `Az.Accounts` is provided through the built-in `Azure`
  service session rather than declared in `Uses.Modules`.
- Connect the Log Analytics service with the tenant and workspace:

  ```powershell
  Connect-Maester -Service CAI.LogAnalytics -ServiceSetting @{
      TenantId = '<tenant GUID>'; WorkspaceId = '<workspace customer GUID>' }
  ```

  The same values can come from `MAESTER_CAI_LOGANALYTICS_TENANTID` and
  `MAESTER_CAI_LOGANALYTICS_WORKSPACEID`, or from `Connections.CAI.LogAnalytics` in
  `maester-config.json`. The `CAInventory.TenantId` and `CAInventory.WorkspaceId`
  settings are an alternative; when both are set they must agree. The connector renews
  its token before it expires (checked once: the renew call ran, but Az returned the
  cached token, so a real refresh is not proven).
