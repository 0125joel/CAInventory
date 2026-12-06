Exclusions are visible and deliberate; uncovered surface is invisible and usually unintentional. This check looks for the applications where interactive sign-ins occurred without a Conditional Access policy being applied, and looks at the result per policy. No policy evaluated at all is a genuine coverage gap; policies that were evaluated but whose conditions didn't hold can be a deliberate exclusion; policies that are all off is coverage that was designed but isn't switched on. Only measures interactive sign-ins within the log window.

**Review question:** Is this traffic without Conditional Access explainable?

**How to read the result**
- **Passed:** every returned interactive sign-in had Conditional Access applied (as in the CAInventory source). Only the sign-ins inside the Graph retention window are covered.
- **Investigate:** the not-applied traffic only has report-only evaluations or unmet policy conditions; the Conditional Access status or policy result is missing or unrecognized; enabled policies exist but no sign-in includes an evaluated policy; a Graph read fails. The test is skipped when no sign-ins are returned.
- **Failed:** some application has not-applied traffic with no evaluated policy or only disabled policies.

**Needs:** Graph (`auditLogs/signIns`, `identity/conditionalAccess/policies`). Maester setting `CAInventory.LookbackDays` (default 90); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** results cover observed interactive traffic only.

<!--- Results --->
%TestResult%
