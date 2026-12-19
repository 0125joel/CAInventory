Exclusions are visible and deliberate; uncovered surface is invisible and usually unintentional. This check looks for the applications where interactive sign-ins occurred without a Conditional Access policy being applied, and looks at the result per policy. No policy evaluated at all is a genuine coverage gap; policies that were evaluated but whose conditions didn't hold can be a deliberate exclusion; policies that are all off, or only in report-only mode, is coverage that was designed but isn't enforced. Only measures interactive sign-ins within the log window.

**Review question:** Is this traffic without Conditional Access explainable?

**How to read the result**
- **Passed:** every assessed sign-in has at least one policy result success or failure, so an enabled policy applied to it. Only the sign-ins inside the Graph retention window are covered. Failed sign-ins without an applied policy are not counted: they gave no access, and a sign-in that fails before the user is known never reaches Conditional Access. Sign-ins to Windows itself (the app Windows Sign In) are not counted either: [Conditional Access does not apply to them](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reports-faq). Configured emergency accounts are shown in the table, not counted.
- **Skipped:** no sign-ins are returned; no sign-in is left to assess; a policy result is unknown or not final (`unknown`, `notEnoughInformation` or a value this check does not know; the result names the value); or policies are on but no sign-in shows an evaluated policy (permissions). Also when a Graph read fails.
- **Failed:** a sign-in (not failed, not an emergency account, not the Windows sign-in) has only notApplied, notEnabled, notAppliedAllAppsExclusion or report-only results, or no evaluated policy. The finding lists each application with its sign-in count, its users and its policy results. A result value this check does not know never hides such a sign-in; the result names the value and how many sign-ins have it.

**Needs:** Graph (`auditLogs/signIns`, `identity/conditionalAccess/policies`, `servicePrincipals` for application names, `users` for the configured emergency accounts). Maester setting `CAInventory.LookbackDays` (default 90); optionally `CAInventory.TenantId`; the emergency accounts `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. No Log Analytics or ARM.

**Not proven:** results cover observed interactive traffic only. A sign-in before the first factor never reaches Conditional Access. Microsoft exempts some sign-ins from Conditional Access to avoid a circular dependency, for example for device registration; the log does not mark those, so they can show up as a gap.

<!--- Results --->
%TestResult%
