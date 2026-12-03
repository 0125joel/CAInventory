# Native Maester rewrite: work in progress

This directory is an incomplete rewrite, not a validated or releasable pack.
It does not require a CAInventory run or an exported assessment. The existing
adapter prototype elsewhere in this branch is separate.

Existing tests and helpers have not been fully audited or executed against
PowerShell, Pester, Maester or a tenant. Registration readiness investigates
group-based or unresolved role assignments rather than expanding their members.
Govern-04 validates the lifecycle catalog and surfaces elapsed/upcoming dates
for review; unlike the CAInventory collector, it does not automatically evaluate
each related check's tenant-specific applicability.
The method matrix still has known gaps: a missing preferred-method field can be
counted as empty, and observed methods without a policy row may not be flagged.
Device-11 does not yet resolve the legacy `GuestsOrExternalUsers` marker in
`excludeUsers`; policies with that marker may have an uncertain audience.
Report-only app-protection policies are inventoried alongside enforcing policies;
review their state before interpreting an audience gap as an active lockout risk.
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
