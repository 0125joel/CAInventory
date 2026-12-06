Records whether a policy is on, running in report-only mode, or off. Useful to know: report-only enforces nothing yet, it only observes.

**How to read the result**
- **Passed:** The CA policies could be read; the test records the policy states and has no other condition.
- **Investigate:** The CA policy list cannot be read.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Enabled, report-only and disabled are not security verdicts.

<!--- Results --->
%TestResult%
