Exclusions are visible and deliberate; uncovered surface is invisible and usually unintentional. This check looks for the applications where interactive sign-ins occurred without a Conditional Access policy being applied, and looks at the result per policy. No policy evaluated at all is a genuine coverage gap; policies that were evaluated but whose conditions didn't hold can be a deliberate exclusion; policies that are all off, or only in report-only mode, is coverage that was designed but isn't enforced. Only measures interactive sign-ins within the log window.

**Review question:** Is this traffic without Conditional Access explainable?

**How to read the result**
- **Passed:** every successful interactive sign-in had Conditional Access applied, or the not-applied traffic was evaluated by enabled policies whose conditions did not match. Only the sign-ins inside the Graph retention window are covered. Failed sign-ins without Conditional Access are not counted: they gave no access, and a sign-in that fails before the user is known never reaches Conditional Access. Sign-ins to Windows itself (the app Windows Sign In) are not counted either: [Conditional Access does not apply to them](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reports-faq).
- **Skipped:** no sign-ins are returned; policies are on but no sign-in includes an evaluated policy; or no gap is proven, but some sign-ins have a Conditional Access status or policy result this check does not recognize (the result names the value). Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** some application has not-applied traffic with no evaluated policy, only disabled policies, or a report-only policy that would have acted (reportOnlySuccess, reportOnlyFailure or reportOnlyInterrupted; reportOnlyNotApplied does not count). The finding lists each application with its sign-in count and why no policy was enforced. A Conditional Access value this check does not recognize never hides such a gap; the result names the value and how many sign-ins have it.

**Needs:** Graph (`auditLogs/signIns`, `identity/conditionalAccess/policies`). Maester setting `CAInventory.LookbackDays` (default 90); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** results cover observed interactive traffic only. Microsoft exempts some sign-ins from Conditional Access to avoid a circular dependency, for example for device registration; the log does not mark those, so they can show up as a gap.

<!--- Results --->
%TestResult%
